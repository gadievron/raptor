"""Private ordinary SDK producer attribution; no completion or proof issuer.

Only actual original lexical producers enroll this evidence. No decoded row,
callback flag, equal response, cached response or constructed outcome can enroll.
The historical completion/ACK consumer is deliberately absent in this epoch.
"""

from core.schema_constants import AuditStatus as _AuditStatus
_AUDIT_STATUS_FINDING = _AuditStatus.FINDING.value
_AUDIT_STATUS_SUSPICIOUS = _AuditStatus.SUSPICIOUS.value

from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import (SEALED_CHECKER as _BINARY_CHECKER_BINDING,
    SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING,
    PEERS as _BINARY_ENDPOINT_PEERS, seal_endpoints as _seal_binary_endpoint_catalog)

from contextlib import contextmanager
from contextvars import ContextVar
from types import CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType
from dataclasses import dataclass
from functools import wraps
import math
from core.llm.providers import StructuredResponse as _OriginalStructuredResponse
from .original_glance_members import _NormalizedOutcomeMaterial as _OriginalNormalizedMaterial
from threading import RLock
from weakref import ref
from .evidence_grade import _original_model_normalizers as _MODEL_NORMALIZERS

_LOCK = RLock()
_CAPTURES = {}  # type: dict[int, tuple[ref[object], ...]]
_OUTCOMES = {}  # type: dict[int, tuple[object, ...]]
_ANNOTATIONS = {}  # type: dict[int, tuple[object, ...]]
_NATIVE_RETURNS = {}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_REFUSALS = {}  # type: dict[int, tuple[ref[object], str]]
_EVIDENCE = {}  # type: dict[int, tuple[ref[object], ...]]
_CONSUMED = {}  # type: dict[int, ref[object]]
_LIMIT = 16
_PRODUCER = ContextVar("original_ordinary_review_producer", default=None)


def _builtin_pin(value):
    """Single-pass bounded snapshot; no unchecked second traversal/equality."""
    remaining = 20000
    chars = 0
    def reserve(count):
        nonlocal remaining
        if count > remaining:
            raise ValueError('ordinary_native_pure_allocation_budget')
        remaining -= count
    def visit(item, depth, reserved=False):
        nonlocal chars
        if not reserved:
            reserve(1)
        if depth > 16:
            raise ValueError('ordinary_native_pure_tree_budget')
        kind = type(item)
        if kind is str:
            chars += len(item)
            if chars > 2 * 1024 * 1024:
                raise ValueError('ordinary_native_pure_text_budget')
            return ('str', item)
        if kind is dict:
            length = len(item)
            reserve(2 * length)
            pairs = tuple(dict.items(item))
            if len(pairs) != length or any(type(key) is not str for key, _ in pairs):
                raise ValueError('ordinary_native_pure_mapping')
            values = []
            for key, child in pairs:
                visit(key, depth + 1, True)
                values.append((key, visit(child, depth + 1, True)))
            return ('dict', tuple(sorted(values)))
        if kind is list:
            length = len(item)
            reserve(length)
            children = tuple(item)
            if len(children) != length:
                raise ValueError('ordinary_native_pure_sequence_changed')
            return ('list', tuple(visit(child, depth + 1, True) for child in children))
        if kind is tuple:
            # Client accounting identities carry tuple-typed fields
            # (e.g. beneficiaries); snapshot them tagged so tuple != list.
            reserve(len(item))
            return ('tuple', tuple(visit(child, depth + 1, True) for child in item))
        if kind is float:
            if not _ISFINITE(item):
                raise ValueError('ordinary_native_pure_float')
            return ('float', item.hex())
        if kind is int:
            if item.bit_length() > 127:
                raise ValueError('ordinary_native_pure_integer')
            return ('int', item)
        if kind is bool:
            return ('bool', item)
        if item is None:
            return ('none',)
        raise ValueError('ordinary_native_pure_non_json')
    return visit(value, 0)


_ISFINITE = math.isfinite
_ABSENT_FIELD = object()


class _DictionaryDescriptorProbe:
    pass


_SHARED_DICTIONARY_DESCRIPTOR = type.__getattribute__(
    _DictionaryDescriptorProbe, '__dict__')['__dict__']
if (type(_SHARED_DICTIONARY_DESCRIPTOR) is not GetSetDescriptorType
        or _SHARED_DICTIONARY_DESCRIPTOR.__objclass__ is not object
        or _SHARED_DICTIONARY_DESCRIPTOR.__name__ != '__dict__'):
    _SHARED_DICTIONARY_DESCRIPTOR = None


def _class_layout(cls, names):
    if type(cls) is not type:
        raise ValueError('ordinary_native_pure_class_metatype')
    mro = type.__getattribute__(cls, '__mro__')
    dictionary = type.__getattribute__(cls, '__dict__').get('__dict__')
    if (type(dictionary) is not GetSetDescriptorType
            or (dictionary.__objclass__ is not cls
                    and not (dictionary is _SHARED_DICTIONARY_DESCRIPTOR
                             and dictionary.__objclass__ is object)) or dictionary.__name__ != '__dict__'):
        raise ValueError('ordinary_native_pure_original_dictionary_descriptor')
    rows = []
    for base in mro:
        namespace = type.__getattribute__(base, '__dict__')
        for name in names:
            value = namespace.get(name, _ABSENT_FIELD)
            if (value is not _ABSENT_FIELD and type(value) not in (str, int, float, bool, tuple, type(None))
                    or type(value) is tuple and len(value) != 0):
                raise ValueError('ordinary_native_pure_data_descriptor')
            rows.append((base, name, value))
    return cls, dictionary, mro, tuple(rows)


def _closed_fields(value, layout):
    if layout is None or type(value) is not layout[0]:
        raise ValueError('ordinary_native_pure_original_instance_type')
    cls, dictionary, mro, rows = layout
    current_mro = type.__getattribute__(cls, '__mro__')
    if (len(current_mro) != len(mro) or any(a is not b for a, b in zip(current_mro, mro))
            or type.__getattribute__(cls, '__dict__').get('__dict__') is not dictionary
            or any(type.__getattribute__(base, '__dict__').get(name, _ABSENT_FIELD) is not original
                   for base, name, original in rows)):
        raise ValueError('ordinary_native_pure_class_layout_changed')
    # Retained original C descriptor: never instance/class field descriptors.
    fields = GetSetDescriptorType.__get__(dictionary, value, cls)
    if type(fields) is not dict or len(fields) > 256:
        raise ValueError('ordinary_native_pure_instance_dictionary')
    length = len(fields)
    pairs = tuple(dict.items(fields))
    if len(pairs) != length or any(type(key) is not str for key, _ in pairs):
        raise ValueError('ordinary_native_pure_instance_dictionary_keys')
    return dict(pairs)  # Closed captured string keys, not mutable live keys.


_RESPONSE_FIELDS = ('cost', 'model', 'provider', 'cached', 'raw', 'tokens_used',
    'input_tokens', 'output_tokens', 'cache_read_tokens', 'cache_write_tokens',
    'resolved_model', 'usage_reported')
_OUTCOME_FIELDS = ('file', 'function', 'status', 'body', 'hypothesis', 'hypotheses',
    'evidence_tool', 'cost_usd', 'model', 'duration_s', 'tokens_in', 'tokens_out',
    'cache_read_tokens', 'cache_write_tokens', 'error_class', 'context_reduced',
    'reused', 'reused_from_run', 'reused_source_anchor', 'provisional', 'verification_tier',
    'clean_basis', 'semantic_confidence', 'provenance_all_trusted', 'caller_attributed',
    'attributed_caller')
_RESPONSE_LAYOUT = _class_layout(_OriginalStructuredResponse, (*_RESPONSE_FIELDS, 'result'))
_MATERIAL_FIELDS = ('witness', 'fields_witness', 'result_witness', 'without_runtime_history',
    'opaque', 'result', 'normalized_original', 'runtime_annotation')
_MATERIAL_LAYOUT = _class_layout(_OriginalNormalizedMaterial, _MATERIAL_FIELDS)
_OUTCOME_NAMES = (*_OUTCOME_FIELDS, 'tools_dispatched', 'tools_errored', 'tools_skipped',
    'tools_inconclusive', 'claim_refutations', 'review_result')
_OUTCOME_LAYOUT = None


@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _MaterialObjects:
    opaque: object
    result: object
    normalized_original: object
    runtime_annotation: object


_OBJECT_DESCRIPTORS = tuple(type.__getattribute__(_MaterialObjects, '__dict__')[name]
    for name in _MATERIAL_FIELDS[4:])
_OBJECT_IDENTITIES = {}  # type: dict[int, tuple[ref[object], tuple[int, ...]]]


def _issue_objects(values):
    objects = _MaterialObjects(*values)
    key = id(objects)
    def gone(original):
        with _LOCK:
            previous = _OBJECT_IDENTITIES.get(key)
            if previous is not None and previous[0] is original:
                _OBJECT_IDENTITIES.pop(key, None)
    with _LOCK:
        _OBJECT_IDENTITIES[key] = (ref(objects, gone), tuple(id(value) for value in values))
    return objects


def _material_objects(material):
    fields = _closed_fields(material, _MATERIAL_LAYOUT)
    return _issue_objects(tuple(fields[name] for name in _MATERIAL_FIELDS[4:]))


def _objects_values(objects):
    if type(objects) is not _MaterialObjects:
        return None
    values = tuple(MemberDescriptorType.__get__(descriptor, objects, _MaterialObjects)
        for descriptor in _OBJECT_DESCRIPTORS)
    with _LOCK:
        original = _OBJECT_IDENTITIES.get(id(objects))
    if (original is None or original[0]() is not objects
            or tuple(id(value) for value in values) != original[1]):
        return None
    return values


def _outcome_result(outcome):
    return _closed_fields(outcome, _OUTCOME_LAYOUT)['review_result']


def _response_pin(response):
    fields = _closed_fields(response, _RESPONSE_LAYOUT)
    return _builtin_pin({name: fields[name] for name in _RESPONSE_FIELDS})


def _outcome_pin(outcome):
    fields = _closed_fields(outcome, _OUTCOME_LAYOUT)
    values = {name: fields[name] for name in _OUTCOME_FIELDS}
    for name in ('tools_dispatched', 'tools_errored', 'tools_skipped', 'tools_inconclusive'):
        value = fields[name]
        if value is None:
            values[name] = None
        elif type(value) in (set, frozenset):
            length = len(value)
            if length > 256:
                raise ValueError('ordinary_native_pure_tool_material')
            captured = tuple(value)
            if len(captured) != length or any(type(item) is not str for item in captured):
                raise ValueError('ordinary_native_pure_tool_material')
            values[name] = sorted(captured)
        else:
            raise ValueError('ordinary_native_pure_tool_material')
    opaque = fields['claim_refutations']
    if type(opaque) is not tuple or len(opaque) > 256:
        raise ValueError('ordinary_native_pure_provenance_container')
    values['claim_refutation_count'] = len(opaque)
    result = fields['review_result']
    if type(result) is not dict:
        raise ValueError('ordinary_native_pure_result_type')
    return (tuple((name, _builtin_pin({name: value})) for name, value in sorted(values.items())),
        _builtin_pin(result))  # Closed primitives ONLY: no raw result/opaque graph.


def _outcome_pin_current(outcome, pin, objects):
    original = _objects_values(objects)
    if original is None:
        return False
    fields = _closed_fields(outcome, _OUTCOME_LAYOUT)
    return (fields['claim_refutations'] is original[0]
        and fields['review_result'] is original[1]
        and _outcome_pin(outcome) == pin)


def _material_pin(material):
    fields = _closed_fields(material, _MATERIAL_LAYOUT)
    values = tuple(fields[name] for name in _MATERIAL_FIELDS[:4])
    if any(type(value) is not str for value in values):
        raise ValueError('ordinary_native_pure_material_shape')
    return values  # Exact primitive witness values only, never arbitrary graph.


def _material_pin_current(material, pin, objects):
    original = _objects_values(objects)
    if original is None:
        return False
    fields = _closed_fields(material, _MATERIAL_LAYOUT)
    return (_material_pin(material) == pin
        and all(fields[name] is value for name, value in zip(_MATERIAL_FIELDS[4:], original)))

class _State:
    def __init__(self):
        self.producer = None
        self.failed = None
        self.sealed = False
        self.observers = []
        self.returns = []
        self.result_pins = []
        self.joined = []
        self.normalizing = None
        self.normalized = None
        self.outcome = None
        self.material = None
        self.material_pins = []  # Scoped ownership only; global registries stay weak.
        self.annotation = None
        self.evidence = None


@dataclass(frozen=True, eq=False)
class _Capture:
    receipt: object
    scope: object
    issued: object
    client: object
    store: object
    state: object


@dataclass(frozen=True, eq=False)
class _ResultPin:
    value: object


_RESULT_PIN_LAYOUT = _class_layout(_ResultPin, ('value',))


def _result_value(pin):
    return _closed_fields(pin, _RESULT_PIN_LAYOUT)['value']


def _raw_pointer_current(row, result):
    if len(row) != 11 or row[0]() is None or row[1]() is None or row[10]() is None:
        return False
    original = _objects_values(row[10]())
    return (original is not None and original[1] is result
        and _result_value(row[1]()) is result
        and _closed_fields(row[0](), _RESPONSE_LAYOUT)['result'] is result)


@dataclass(frozen=True, eq=False)
class _Producer:
    original: object
    single_pass: object
    capture: object
    context: object
    config: object


_REVIEW_FACTORY_CODE_PIN = None


def anchor_review_factory_codes(pin):
    """Accept the review factory's def-time code identity, exactly once.

    Issued by core.audit.llm_review at module level immediately after the
    factory definition. The consumer keeps the issued immutable tuple and
    never re-reads a factory-module attribute, so a later attribute swap
    cannot re-anchor what counts as the authentic bodies, and no mutable
    mapping exists whose keys a colliding forgery could collide with.
    """
    import sys
    global _REVIEW_FACTORY_CODE_PIN
    frame = sys._getframe(1)
    if (_REVIEW_FACTORY_CODE_PIN is not None
            or frame.f_code.co_name != '<module>'
            or frame.f_globals.get('__name__') != 'core.audit.llm_review'
            or type(pin) is not tuple or len(pin) != 2
            or any(type(code) is not CodeType for code in pin)
            or pin[0].co_name != 'review_fn' or pin[1].co_name != '_single_pass'):
        raise ValueError('ordinary_native_not_original_review_factory')
    _REVIEW_FACTORY_CODE_PIN = (pin[0], pin[1])


def _original_review_closure(original):
    # Bind the actual maintained function bodies, never a copied flag or DTO.
    # The expected code objects come from the factory's def-time snapshot,
    # issued once into _REVIEW_FACTORY_CODE_PIN, not from any live factory
    # module attribute: the factory may be wrapped for bounded schema
    # injection while still returning genuine closures, and a check-time
    # attribute swap must not re-anchor the authentic bodies.
    pin = _REVIEW_FACTORY_CODE_PIN
    if pin is None:
        raise ValueError('ordinary_native_not_original_review_factory')
    review_code, single_code = pin
    from . import llm_review
    if (type(original) is not FunctionType or original.__globals__ is not vars(llm_review)
            or original.__code__ is not review_code):
        raise ValueError('ordinary_native_not_original_review_factory')
    cells = dict(zip(original.__code__.co_freevars,
                     (cell.cell_contents for cell in original.__closure__ or ())))
    single = cells.get('_single_pass')
    if (type(single) is not FunctionType or single.__globals__ is not vars(llm_review)
            or single.__code__ is not single_code):
        raise ValueError('ordinary_native_not_original_single_pass')
    single_cells = dict(zip(single.__code__.co_freevars,
                            (cell.cell_contents for cell in single.__closure__ or ())))
    return single, single_cells.get('llm_client')


def bind_original_review_producer(original, *, original_review_passes=1):
    single, client = _original_review_closure(original)
    @wraps(original)
    def produced(ctx, config):
        capture = _selected()
        if capture is None or not _no_other_family():
            return original(ctx, config)
        current_single, current_client = _original_review_closure(original)
        if (current_single is not single or current_client is not client
                or capture.client is not client or capture.receipt.context is not ctx
                or capture.receipt.config is not config or capture.state.producer is not None
                or _PRODUCER.get() is not None):
            _refuse(capture, 'producer', ValueError('ordinary_native_producer_replaced'))
            return original(ctx, config)
        producer = _Producer(original, single, capture, ctx, config)
        capture.state.producer = producer
        token = _PRODUCER.set(producer)
        try:
            return original(ctx, config)
        finally:
            _PRODUCER.reset(token)
    if type(original_review_passes) is not int or original_review_passes < 1:
        raise ValueError('ordinary_native_factory_review_passes')
    if 2 <= original_review_passes <= 16:
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _PANEL_LOOKUP_BINDING[2]('record_original_panel_factory')(produced,original,original_review_passes)
    return produced


def _producer_current(capture):
    value = _PRODUCER.get()
    return (type(value) is _Producer and capture.state.producer is value
        and value.capture is capture and value.context is capture.receipt.context
        and value.config is capture.receipt.config
        and _original_review_closure(value.original) == (value.single_pass, capture.client))


def _no_other_family():
    from .original_glance_members import _ACTIVE_BATCH, _FULL_INVOCATION
    from .original_flow_members import _ACTIVE_FLOW
    from .knowledge_study import _FULL_SOURCE_CALL
    return all(value.get() is None for value in (
        _ACTIVE_BATCH, _FULL_INVOCATION, _ACTIVE_FLOW, _FULL_SOURCE_CALL))


def _refuse(capture, operation, error):
    # Global refusal retains no exception/traceback/runtime cycle. The exact
    # error object remains local to the capture for diagnostic chaining only.
    with _LOCK:
        row = _REFUSALS.get(id(capture))
        if row is None:
            _REFUSALS[id(capture)] = (ref(capture), operation)
        registered = _CAPTURES.get(id(capture))
        original_state = registered[-1]() if registered is not None else None
        if type(original_state) is _State and vars(original_state).get('failed') is None:
            object.__setattr__(original_state, 'failed', (operation, error))


def _refused(capture):
    with _LOCK:
        row = _REFUSALS.get(id(capture))
        return row is not None and row[0]() is capture


def _registered(capture):
    if type(capture) is not _Capture:
        return False
    with _LOCK:
        row = _CAPTURES.get(id(capture))
        if row is None or row[0]() is not capture:
            return False
        objects = (capture.receipt, capture.scope, capture.issued,
                   capture.client, capture.store, capture.state)
        return all(pointer() is value for pointer, value in zip(row[1:], objects))


def _response_material(response):
    from .original_glance_members import _native_result_witness
    fields = ('cost', 'model', 'provider', 'cached', 'raw', 'tokens_used',
              'input_tokens', 'output_tokens', 'cache_read_tokens',
              'cache_write_tokens', 'resolved_model', 'usage_reported')
    return _native_result_witness({name: object.__getattribute__(response, name)
                                   for name in fields})


def _native_rows(capture):
    with _LOCK:
        value = _NATIVE_RETURNS.get(id(capture))
        if value is None or value[0]() is not capture:
            return ()
        return value[1]


def _joined(capture):
    return tuple(row for row in _native_rows(capture) if row[6])


def _raw_current(capture):
    for row in _joined(capture):
        if (len(row) != 11 or row[0]() is None or row[1]() is None
                or not _raw_pointer_current(row, _result_value(row[1]()))
                or _builtin_pin(_result_value(row[1]())) != row[8]
                or _closed_fields(row[0](), _RESPONSE_LAYOUT)['cached'] is not False
                or _response_pin(row[0]()) != row[9]):
            return False
    return True


def _identity_current(capture):
    """Pure pointer/lifetime phase; no physical source reader or SDK callback."""
    from . import primary_review_input as primary
    if not _registered(capture):
        return False
    receipt = capture.receipt
    state = primary._issued(receipt)
    runtime = receipt.runtime
    return (state is not None and state.get('ordinary_capture', lambda: None)() is capture
        and receipt.deliveries.native_capture is capture
        and runtime._accounting_config is receipt.config
        and receipt.config.llm_budget_client is capture.client
        and capture.client._attempt_reservation_store is capture.store
        and runtime._resume_original_issued_unit(receipt.owner.occurrence) is capture.issued
        and capture.issued.lease is receipt.unit_lease
        and primary.original_input_lifetime_current(receipt, receipt.context)
        and not _refused(capture) and capture.state.failed is None and _raw_current(capture))


def _live(capture):
    from . import primary_review_input as primary
    from .knowledge_calls import _current
    return (_identity_current(capture) and not capture.state.sealed
        and _no_other_family() and _current.get() is capture.scope
        and not capture.scope.closed.is_set()
        and primary._dispatch_state(capture.receipt) is not None
        and capture.receipt.dispatch_current(capture.receipt.context)
        and capture.scope.preparation_current() is True and _producer_current(capture))


def _selected():
    from .primary_review_input import _active_primary
    receipt = _active_primary.get()
    if receipt is None:
        return None
    capture = getattr(receipt.deliveries, 'native_capture', None)
    return capture if _registered(capture) else None


def _optional(operation):
    @wraps(operation)
    def observed(*args, **kwargs):
        capture = _selected()
        if capture is None:
            return None
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        try:
            return operation(capture, *args, **kwargs)
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except Exception as error:
            _refuse(capture, operation.__name__, error)
            return None
    return observed


@contextmanager
def original_ordinary_capture(receipt):
    from . import primary_review_input as primary
    from .knowledge_calls import _current, _Scope
    from core.llm.client import LLMClient
    from .attempt_reservations import AttemptReservations
    scope = _current.get()
    runtime = receipt.runtime
    issued = runtime._resume_original_issued_unit(receipt.owner.occurrence)
    # Optional family: legacy/custom/other original families stay unchanged.
    if (runtime._accounting_config is None or not _no_other_family()
            or type(receipt.client) is not LLMClient):
        yield None
        return
    capture = None
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    try:
        if (type(scope) is not _Scope or issued is None
                or issued.lease is not receipt.unit_lease
                or runtime._accounting_config is not receipt.config
                or receipt.config.llm_budget_client is not receipt.client
                or type(receipt.client._attempt_reservation_store) is not AttemptReservations
                or primary._dispatch_state(receipt) is None
                or scope.preparation_current() is not True):
            raise ValueError('ordinary_native_capture_not_original_scope')
        capture = _Capture(receipt, scope, issued, receipt.client,
                           receipt.client._attempt_reservation_store, _State())
        key = id(capture)
        def gone(original):
            with _LOCK:
                row = _CAPTURES.get(key)
                if row is not None and row[0] is original:
                    _CAPTURES.pop(key, None)
                    _OUTCOMES.pop(key, None)
                    _ANNOTATIONS.pop(key, None)
                    _NATIVE_RETURNS.pop(key, None)
                    _REFUSALS.pop(key, None)
                    _CONSUMED.pop(key, None)
        pointers = tuple(ref(value) for value in (
            receipt, scope, issued, capture.client, capture.store, capture.state))
        with _LOCK:
            state = primary._dispatch_state(receipt)
            if (state is None or state.get('ordinary_capture') is not None
                    or receipt.deliveries.native_capture is not None):
                raise ValueError('ordinary_native_capture_reissued')
            _CAPTURES[key] = (ref(capture, gone), *pointers)
            state['ordinary_capture'] = ref(capture)
            receipt.deliveries.native_capture = capture
    except (LLMBudgetExceededError, LLMCallAdmissionRefused):
        raise
    except Exception:
        # Optional attribution unavailable; keep actual source review behavior.
        capture = None
    original_state = capture.state if capture is not None else None
    try:
        yield capture
    finally:
        if type(original_state) is _State:
            # Never invoke a substituted capture/state/protocol during unwind.
            object.__setattr__(original_state, 'sealed', True)


@_optional
def remember_original_primary_observer(capture, runtime, key, client, scope, observer):
    from .knowledge_resume_auxiliary import _OriginalAuxiliaryObservation
    if (not _live(capture) or runtime is not capture.receipt.runtime
            or key != capture.receipt.owner.occurrence or client is not capture.client
            or scope is not capture.scope or type(observer) is not _OriginalAuxiliaryObservation
            or observer.issued is not capture.issued or observer.runtime is not runtime
            or observer.client is not client or observer.scope is not scope
            or observer.store is not capture.store):
        raise ValueError('ordinary_native_observer_not_original_factory')
    observer._current()  # Physical PRE outside locks.
    if any(value is observer for value in capture.state.observers):
        raise ValueError('ordinary_native_observer_reissued')
    if len(capture.state.observers) >= _LIMIT:
        raise ValueError('ordinary_native_observer_bound')
    capture.state.observers.append(observer)


def original_ordinary_primary_delegate(client, scope, method):
    capture = _selected()
    if capture is None or not _no_other_family():
        return None
    if not _live(capture) or client is not capture.client or scope is not capture.scope:
        _refuse(capture, 'delegate', ValueError('ordinary_native_delegate_scope_changed'))
        return None
    if method != 'generate_structured':
        return None
    from core.llm.client import _original_native_generation_delegate
    from .original_glance_members import _native_metadata, _native_result_witness
    from core.llm.providers import StructuredResponse
    bound = _original_native_generation_delegate(client, method)
    invoked = False
    def invoke(*args, **kwargs):
        nonlocal invoked
        from .knowledge_calls import KnowledgeCallRefused
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        observer = kwargs.get('accounting_attempt_observer')
        if (invoked or not _live(capture)
                or not any(value is observer for value in capture.state.observers)
                or observer.client is not client or observer.scope is not scope
                or observer.issued is not capture.issued or observer.store is not capture.store):
            raise KnowledgeCallRefused('ordinary_native_invocation_not_original')
        invoked = True
        # This exact loader-produced method performs dispatch, never a flag.
        response = bound(*args, **kwargs)
        try:
            observer._current()
            current = _original_native_generation_delegate(client, method)
            if (current.__func__ is not bound.__func__ or current.__self__ is not client
                    or type(response) is not StructuredResponse
                    or type(object.__getattribute__(response, 'result')) is not dict
                    or object.__getattribute__(response, 'cached') is not False
                    or not _live(capture)):
                raise ValueError('ordinary_native_actual_return_changed_or_cached')
            result = object.__getattribute__(response, 'result')
            metadata = _native_metadata(response)
            witness = _native_result_witness(result)
            with observer._lock:
                returned = tuple((dict(value['identity']), value['receipt'])
                    for value in observer._accepted.values()
                    if value['returned'] and not value['pending'])
            if not returned or len(capture.state.returns) >= _LIMIT:
                raise ValueError('ordinary_native_return_without_actual_response')
            result_pin = _ResultPin(result)
            capture.state.result_pins.append(result_pin)
            raw_objects = _issue_objects((None, result, None, None))
            capture.state.material_pins.append(raw_objects)
            row = (ref(response), ref(result_pin), witness, metadata, ref(observer),
                   returned, False, _response_material(response),
                   _builtin_pin(result), _response_pin(response), ref(raw_objects))
            with _LOCK:
                prior = _native_rows(capture)
                if len(prior) >= _LIMIT:
                    raise ValueError('ordinary_native_return_bound')
                _NATIVE_RETURNS[id(capture)] = (ref(capture), (*prior, row))
            capture.state.returns.append((response, result, witness, metadata,
                                          observer, returned, False, row[7]))
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except Exception as error:
            _refuse(capture, 'actual_return', error)
        # Unqualified/cached result is retained, never retried or given authority.
        return response
    return invoke


@_optional
def record_original_primary_sdk_return(capture, client, response, result, *, cost, model):
    from .original_glance_members import _native_result_witness, _native_metadata
    if not _live(capture) or client is not capture.client:
        raise ValueError('ordinary_native_coercer_scope_changed')
    matches = [(index, row) for index, row in enumerate(_native_rows(capture))
               if row[0]() is response and not row[6]]
    if len(matches) != 1:
        raise ValueError('ordinary_native_coercer_not_actual_return')
    index, row = matches[0]
    if (row[1]() is None or not _raw_pointer_current(row, result) or _native_result_witness(result) != row[2]
            or _native_metadata(response) != row[3]
            or object.__getattribute__(response, 'cached') is not False
            or _response_material(response) != row[7]
            or type(cost) is not float or cost != row[3][0]
            or type(model) is not str or model != row[3][1]):
        raise ValueError('ordinary_native_coercer_result_or_metadata_replaced')
    with _LOCK:
        prior = _native_rows(capture)
        if index >= len(prior) or prior[index] is not row or row[6]:
            raise ValueError('ordinary_native_return_join_raced')
        joined = (*row[:6], True, *row[7:])
        _NATIVE_RETURNS[id(capture)] = (ref(capture), (*prior[:index], joined, *prior[index+1:]))
    capture.state.returns[index] = (response, row[1]().value, row[2], row[3], row[4](), row[5], True, row[7])
    capture.state.joined.append(capture.state.returns[index])


@_optional
def original_primary_normalizing(capture, result):
    _MODEL_NORMALIZERS()
    if not _joined(capture) or _joined(capture)[-1][1]().value is not result or not _live(capture):
        raise ValueError('ordinary_native_normalizing_not_joined')
    capture.state.normalizing = result


@_optional
def original_primary_normalized(capture, result):
    drop, defang, _ = _MODEL_NORMALIZERS()
    if (not _live(capture) or not _joined(capture)
            or capture.state.normalizing is not _joined(capture)[-1][1]().value
            or type(result) is not dict):
        raise ValueError('ordinary_native_normalized_not_original_transition')
    from .original_glance_members import _native_result_witness
    expected = defang(drop(capture.state.normalizing))
    _MODEL_NORMALIZERS()
    if _native_result_witness(expected) != _native_result_witness(result):
        raise ValueError('ordinary_native_normalizer_not_permitted_transition')
    capture.state.normalized = result


@_optional
def record_original_primary_outcome(capture, ctx, config, result, outcome):
    _MODEL_NORMALIZERS()
    from .original_glance_members import _normalized_outcome_material
    from .orchestrator import ReviewOutcome
    if (not _live(capture) or ctx is not capture.receipt.context
            or config is not capture.receipt.config or type(outcome) is not ReviewOutcome
            or capture.state.normalized is not result or outcome.review_result is not result
            or capture.state.outcome is not None):
        raise ValueError('ordinary_native_outcome_not_actual_constructor')
    metadata = _joined(capture)[-1][3]
    if type(outcome.cost_usd) is not float or (outcome.cost_usd, outcome.model) != metadata[:2]:
        raise ValueError('ordinary_native_outcome_metadata_changed')
    material = _normalized_outcome_material(outcome)
    global _OUTCOME_LAYOUT
    if _OUTCOME_LAYOUT is None:
        _OUTCOME_LAYOUT = _class_layout(type(outcome), _OUTCOME_NAMES)
    pure = _outcome_pin(outcome)
    material_pin = _material_pin(material)
    objects = _material_objects(material)
    with _LOCK:
        if id(capture) in _OUTCOMES:
            raise ValueError('ordinary_native_outcome_producer_reissued')
        _OUTCOMES[id(capture)] = (ref(capture), ref(outcome), ref(material), pure, material_pin, ref(objects))
        capture.state.material_pins.append(objects)
        capture.state.outcome = outcome
        capture.state.material = material


@dataclass(frozen=True, eq=False)
class _Annotation:
    capture: object
    observation: object
    origin: object
    attempt_id: str
    incoming: object
    material: object
    history: object = None
    outgoing: object = None
    completed: bool = False


def _produced_identity(capture, outcome):
    with _LOCK:
        row = _OUTCOMES.get(id(capture))
        if (row is None or row[0]() is not capture or row[1]() is not outcome
                or capture.state.outcome is not outcome
                or row[2]() is not capture.state.material):
            return False
        return True


def _produced_current(capture, outcome):
    if not _produced_identity(capture, outcome):
        return False
    with _LOCK:
        row = _OUTCOMES.get(id(capture))
    return (row is not None and len(row) == 6 and row[5]() is not None
        and _outcome_pin_current(outcome, row[3], row[5]())
        and _material_pin_current(capture.state.material, row[4], row[5]()))


def _annotation_original(capture, event):
    with _LOCK:
        row = _ANNOTATIONS.get(id(capture))
        return (row is not None and row[0]() is capture and row[1]() is event
            and row[2]() is event.material and event.incoming is _closed_fields(event.material, _MATERIAL_LAYOUT)['result']
            and len(row) == 6 and row[5]() is not None
            and _material_pin_current(event.material, row[4], row[5]())
            and _builtin_pin(event.incoming) == row[3]
            and event.origin is capture.receipt.origin
            and event.attempt_id == capture.receipt.owner.attempt_id)


def _original_annotation_observation_current(receipt, observation):
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    return _PANEL_LOOKUP_BINDING[2]('original_panel_observation_current')(receipt, observation)


def _annotation_capture(runtime, ctx, config, outcome, origin, attempt_id):
    key = runtime._gap_key({'file': origin.file, 'name': origin.function,
                            'line_start': origin.line_start})
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    observation = _PANEL_LOOKUP_BINDING[2]('original_panel_observation')(runtime,ctx,origin,attempt_id)
    if observation is None:
        with runtime._lock:
            observation = runtime._primary_source_observations.get(key)
    if observation is None:
        return None
    receipt = observation[1]
    capture = getattr(receipt.deliveries, 'native_capture', None)
    if not _registered(capture):
        return None
    if (not _identity_current(capture) or observation[2] is not outcome
            or receipt.context is not ctx or receipt.config is not config
            or receipt.origin is not origin or receipt.owner.attempt_id != attempt_id
            or not _produced_identity(capture, outcome) or not capture.state.sealed):
        raise ValueError('ordinary_native_annotation_not_original_observation')
    return capture, observation


def begin_original_primary_annotation(runtime, ctx, config, outcome, origin, attempt_id):
    from .original_glance_members import _normalized_outcome_material_current
    try:
        selected = _annotation_capture(runtime, ctx, config, outcome, origin, attempt_id)
        if selected is None:
            return None
        capture, observation = selected
        if (capture.state.annotation is not None or not capture.receipt.current(ctx)
                or not _normalized_outcome_material_current(outcome, capture.state.material)):
            raise ValueError('ordinary_native_annotation_incoming_changed')
        event = _Annotation(capture, observation, origin, attempt_id,
                            outcome.review_result, capture.state.material)
        incoming_pin = _builtin_pin(event.incoming)
        material_pin = _material_pin(event.material)
        with _LOCK:
            original_outcome = _OUTCOMES.get(id(capture))
        if original_outcome is None or len(original_outcome) != 6 or original_outcome[5]() is None:
            raise ValueError('ordinary_native_annotation_original_objects_unavailable')
        objects = original_outcome[5]()
        from .assessment_publication import _RUN_OWNER_LOCK
        with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock, _LOCK:
            if (not _identity_current(capture) or capture.state.annotation is not None
                    or (not _original_annotation_observation_current(capture.receipt,observation)
                        and runtime._primary_source_observations.get(capture.receipt.owner.occurrence) is not observation)
                    or not _produced_current(capture, outcome)
                    or not _material_pin_current(event.material, material_pin, objects)
                    or _builtin_pin(event.incoming) != incoming_pin):
                raise ValueError('ordinary_native_annotation_begin_cas_changed')
            if id(capture) in _ANNOTATIONS:
                raise ValueError('ordinary_native_annotation_reissued')
            _ANNOTATIONS[id(capture)] = (ref(capture), ref(event), ref(event.material), incoming_pin, material_pin, ref(objects))
            capture.state.annotation = event
        return event
    except Exception as error:
        if 'capture' in locals():
            _refuse(capture, 'annotation_begin', error)
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        if isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)):
            raise
        return None


def finish_original_primary_annotation(runtime, ctx, config, outcome, origin,
                                        attempt_id, event, history):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current', 'binary_runtime_record', 'is_binary_source')):
        raise ValueError('original_binary_endpoint_definition_changed')
    if event is None:
        return
    capture = event.capture
    try:
        from .original_glance_members import _normalized_outcome_material, _native_result_witness
        selected = _annotation_capture(runtime, ctx, config, outcome, origin, attempt_id)
        if (selected is None or selected[0] is not capture or selected[1] is not event.observation
                or type(event) is not _Annotation or not _annotation_original(capture, event)
                or capture.state.annotation is not event
                or event.completed or type(history) is not dict
                or type(outcome.review_result) is not dict or outcome.review_result is event.incoming
                or _outcome_result(outcome).get('review_claims') is not history
                or history is event.incoming.get('review_claims')):
            raise ValueError('ordinary_native_annotation_not_original_transition')
        after = _normalized_outcome_material(outcome)
        after_pin = _outcome_pin(outcome)
        after_material_pin = _material_pin(after)
        after_objects = _material_objects(after)
        with _LOCK:
            original_annotation = _ANNOTATIONS.get(id(capture))
        if original_annotation is None or len(original_annotation) != 6 or original_annotation[5]() is None:
            raise ValueError('ordinary_native_annotation_original_pin_unavailable')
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current', 'binary_runtime_record', 'is_binary_source')):
            raise ValueError('original_binary_endpoint_definition_changed')
        runtime_material_current = after.without_runtime_history == event.material.without_runtime_history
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
        if ((_binary_call_args:=(capture.receipt.source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','is_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
            # Only the actual original Runtime adds this measured binding.
            # Incoming model keys cannot be relabeled as pipeline authority.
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
            if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current', 'binary_runtime_record')):
                raise ValueError('original_binary_endpoint_definition_changed')
            runtime_material_current = ("binary_review_binding" not in event.incoming
                and ((_binary_call_args:=(capture.receipt,outcome)),(_binary_call_kwargs:={'physical':False}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_native_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                and _native_result_witness(outcome.review_result.get("binary_review_binding"))
                    == _native_result_witness(((_binary_call_args:=(capture.receipt,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_runtime_record') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4])
                and _native_result_witness({key:value for key,value in outcome.review_result.items()
                    if key not in ("review_claims","binary_review_binding")}) == event.material.without_runtime_history)
        if (after.fields_witness != event.material.fields_witness
                or after.opaque is not event.material.opaque
                or not runtime_material_current
                or _native_result_witness(event.incoming) != event.material.result_witness):
            raise ValueError('ordinary_native_annotation_changed_model_material')
        _native_result_witness(history)
        if not capture.receipt.current(ctx):
            raise ValueError('ordinary_native_annotation_source_changed')
        from .assessment_publication import _RUN_OWNER_LOCK
        with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock, _LOCK:
            if (not _identity_current(capture) or not _annotation_original(capture, event)
                    or capture.state.annotation is not event or event.completed or _outcome_result(outcome).get('review_claims') is not history
                    or (not _original_annotation_observation_current(capture.receipt,event.observation)
                        and runtime._primary_source_observations.get(capture.receipt.owner.occurrence) is not event.observation)
                    or not _outcome_pin_current(outcome, after_pin, after_objects)
                    or not _material_pin_current(after, after_material_pin, after_objects)
                    or _ANNOTATIONS.get(id(capture)) is not original_annotation
                    or not _material_pin_current(event.material, original_annotation[4], original_annotation[5]())
                    or _builtin_pin(event.incoming) != original_annotation[3]):
                raise ValueError('ordinary_native_annotation_finish_cas_changed')
            object.__setattr__(event, 'outgoing', _outcome_result(outcome))
            object.__setattr__(event, 'history', history)
            object.__setattr__(event, 'completed', True)
            _OUTCOMES[id(capture)] = (ref(capture), ref(outcome), ref(after), after_pin, after_material_pin, ref(after_objects))
            capture.state.material_pins.append(after_objects)
            capture.state.material = after
    except Exception as error:
        _refuse(capture, 'annotation_finish', error)
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        if isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)):
            raise


def _ordinary_primary_producer_observation(receipt, outcome):
    """Denial-only diagnostic. It never returns a transferable completion handle."""
    capture = getattr(getattr(receipt, 'deliveries', None), 'native_capture', None)
    if not _registered(capture):
        return {'observed': False, 'authority': False}
    from .original_glance_members import _normalized_outcome_material_current
    event = capture.state.annotation
    current = (not _refused(capture) and capture.state.failed is None and _raw_current(capture) and type(event) is _Annotation
        and event.completed and capture.state.outcome is outcome
        and _annotation_original(capture, event) and _produced_current(capture, outcome)
        and event.outgoing is _outcome_result(outcome)
        and _outcome_result(outcome).get('review_claims') is event.history
        and _normalized_outcome_material_current(outcome, capture.state.material))
    return {'observed': bool(current), 'authority': False,
            'completion_enabled': False, 'cached_supported': False}


def _observe_original_primary_producer(receipt, outcome):
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    try:
        return _ordinary_primary_producer_observation(receipt, outcome)
    except (LLMBudgetExceededError, LLMCallAdmissionRefused):
        raise
    except Exception as error:
        capture = getattr(getattr(receipt, 'deliveries', None), 'native_capture', None)
        if _registered(capture):
            _refuse(capture, 'diagnostic', error)
        return {'observed': False, 'authority': False, 'completion_enabled': False,
                'cached_supported': False}


@dataclass(frozen=True, eq=False)
class _ProducerEvidence:
    capture: object
    receipt: object
    outcome: object
    material: object
    annotation: object


_EVIDENCE_NAMES = ('capture','receipt','outcome','material','annotation')
_EVIDENCE_LAYOUT = _class_layout(_ProducerEvidence,_EVIDENCE_NAMES)


def _issued_evidence_capture(evidence):
    # Provenance lookup never consults mutable evidence attributes.
    with _LOCK:
        row=_EVIDENCE.get(id(evidence))
        if row is None or len(row)!=6 or row[0]()is not evidence:return None
        return row[1]()


def _evidence_fields(evidence):
    if type(evidence)is not _ProducerEvidence:return None
    try:
        return _closed_fields(evidence,_EVIDENCE_LAYOUT)
    except ValueError as error:
        capture=_issued_evidence_capture(evidence)
        if capture is not None:_refuse(capture,'evidence_layout',error)
        return None


def _new_original_evidence(capture,receipt,outcome,material,annotation):
    # The retained original C dictionary bypasses mutable dataclass field
    # descriptors and any replacement constructor. Construction is no grant;
    # the actual one-use issuer below still registers the exact instance.
    value=object.__new__(_ProducerEvidence)
    _closed_fields(value,_EVIDENCE_LAYOUT)
    dictionary=_EVIDENCE_LAYOUT[1]
    fields=GetSetDescriptorType.__get__(dictionary,value,_ProducerEvidence)
    dict.update(fields,zip(_EVIDENCE_NAMES,(capture,receipt,outcome,material,annotation)))
    _closed_fields(value,_EVIDENCE_LAYOUT)
    return value


def _evidence_issued(evidence, receipt, outcome):
    fields=_evidence_fields(evidence)
    if fields is None or not _registered(fields['capture']):return False
    capture=fields['capture']
    with _LOCK:
        row = _EVIDENCE.get(id(evidence))
        if row is None or len(row)!=6 or row[0]() is not evidence:
            return False
        expected = tuple(fields[name]for name in _EVIDENCE_NAMES)
        return (all(pointer() is value for pointer, value in zip(row[1:], expected))
            and receipt is fields['receipt'] and outcome is fields['outcome']
            and capture.state.evidence is evidence
            and _CONSUMED.get(id(capture), lambda: None)() is evidence)


def _original_primary_outcome_identity_current(evidence, receipt, outcome):
    """Pure published-phase comparison; NEVER source/Path/preparation I/O.

    The consumer must additionally perform physical_current outside its locks
    and compare this exact evidence again in its final semantic CAS.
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current', 'is_binary_source')):
        raise ValueError('original_binary_endpoint_definition_changed')
    from .primary_review_input import original_published_input_identity_current
    if not _evidence_issued(evidence, receipt, outcome):
        return False
    fields=_evidence_fields(evidence)
    if fields is None:return False
    capture = fields['capture']
    event = fields['annotation']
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current', 'is_binary_source')):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current', 'is_binary_source')):
        raise ValueError('original_binary_endpoint_definition_changed')
    binary_current = (not ((_binary_call_args:=(receipt.source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','is_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        or ((_binary_call_args:=(receipt,outcome)),(_binary_call_kwargs:={'physical':False}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_native_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4])
    return (binary_current and _registered(capture) and not _refused(capture)
        and capture.receipt is receipt and capture.state.failed is None
        and receipt.deliveries.native_capture is capture
        and receipt.runtime._accounting_config is receipt.config
        and receipt.config.llm_budget_client is capture.client
        and capture.client._attempt_reservation_store is capture.store
        and _raw_current(capture) and _produced_current(capture, outcome)
        and capture.state.material is fields['material']
        and capture.state.annotation is event and _annotation_original(capture, event)
        and event.completed and event.outgoing is _outcome_result(outcome)
        and _outcome_result(outcome).get('review_claims') is event.history
        and original_published_input_identity_current(receipt, receipt.context))


def original_primary_outcome_identity_current(evidence, receipt, outcome):
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    try:
        return _original_primary_outcome_identity_current(evidence, receipt, outcome)
    except (LLMBudgetExceededError, LLMCallAdmissionRefused):
        raise
    except Exception as error:
        capture=_issued_evidence_capture(evidence)
        if capture is not None and _registered(capture):
            _refuse(capture, 'evidence_identity', error)
        return False


def original_primary_outcome_physical_current(evidence, receipt, outcome):
    """Outside-lock physical phase; no replacement owner is created."""
    if not original_primary_outcome_identity_current(evidence, receipt, outcome):
        return False
    from .primary_review_input import original_input_physical_current
    if not original_input_physical_current(receipt):
        return False
    return original_primary_outcome_identity_current(evidence, receipt, outcome)


def consume_original_primary_outcome(receipt, outcome):
    """One private data join, NOT completion/ACK/tool/publication authority."""
    capture = getattr(getattr(receipt, 'deliveries', None), 'native_capture', None)
    if not _registered(capture):
        return None
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    try:
        event = capture.state.annotation
        if (not _identity_current(capture) or not _produced_current(capture, outcome)
                or type(event) is not _Annotation or not _annotation_original(capture, event)
                or not event.completed or event.outgoing is not _outcome_result(outcome)
                or _outcome_result(outcome).get('review_claims') is not event.history
                or not capture.receipt.current(receipt.context)):
            return None
        material=capture.state.material
        evidence = _new_original_evidence(capture, receipt, outcome, material, event)
        key = id(evidence)
        def gone(original):
            with _LOCK:
                previous = _EVIDENCE.get(key)
                if previous is not None and previous[0] is original:
                    _EVIDENCE.pop(key, None)
        from .assessment_publication import _RUN_OWNER_LOCK
        with _RUN_OWNER_LOCK, receipt.owner.registry.lock, receipt.runtime._lock, _LOCK:
            if (not _identity_current(capture) or not _produced_current(capture, outcome)
                    or id(capture) in _CONSUMED or capture.state.evidence is not None
                    or capture.state.annotation is not event or not _annotation_original(capture, event)
                    or not event.completed or event.outgoing is not _outcome_result(outcome)):
                return None
            _EVIDENCE[key] = (ref(evidence, gone), *(ref(value) for value in (
                capture, receipt, outcome, material, event)))
            _CONSUMED[id(capture)] = ref(evidence)
            capture.state.evidence = evidence
        return evidence
    except (LLMBudgetExceededError, LLMCallAdmissionRefused):
        raise
    except Exception as error:
        _refuse(capture, 'consume', error)
        return None


def _reasoned_mechanisms(primary, hypotheses):
    """Closed explicit current mechanisms; model-refuted entries grant none."""
    if primary is None:
        primary = ''
    if type(primary) is not str or len(primary) > 32768:
        return None
    if hypotheses is None:
        hypotheses = []
    if type(hypotheses) is not list or len(hypotheses) > 16:
        return None
    values = [primary] if primary.strip() else []
    withdrawn = set()
    for item in hypotheses:
        if type(item) is not dict:
            return None
        mechanism = dict.get(item, 'mechanism')
        if type(mechanism) is not str or not mechanism.strip() or len(mechanism) > 32768:
            return None
        confidence = dict.get(item, 'confidence')
        if confidence is not None and type(confidence) is not str:
            return None
        if type(confidence) is str and confidence.strip().lower() == 'refuted':
            withdrawn.add(mechanism.strip().lower())
        else:
            values.append(mechanism)
    # The same explicit withdrawal also excludes a duplicated headline. A
    # contradictory active duplicate cannot choose a winning interpretation.
    current = {value for value in values if value.strip().lower() not in withdrawn}
    return tuple(sorted(current)) if current else None


def original_affirmative_concern(evidence, receipt, outcome):
    """Raw-return DATA: original G currentness must separately admit its use."""
    if not original_primary_outcome_identity_current(evidence, receipt, outcome):
        return None
    issued = _evidence_fields(evidence)
    if issued is None:
        return None
    rows = _joined(issued['capture'])
    if len(rows) != 1:
        return None
    raw = _result_value(rows[0][1]())
    fields = _closed_fields(outcome, _OUTCOME_LAYOUT)
    if type(raw) is not dict:
        return None
    status = dict.get(raw, 'status')
    mechanisms = _reasoned_mechanisms(dict.get(raw, 'hypothesis'), dict.get(raw, 'hypotheses'))
    normalized = _reasoned_mechanisms(fields['hypothesis'], fields['hypotheses'])
    if (type(status) is not str or status not in (_AUDIT_STATUS_FINDING, _AUDIT_STATUS_SUSPICIOUS)
            or mechanisms is None or fields['status'] != status or normalized != mechanisms):
        return None
    return status, mechanisms


from .binary_endpoint_registry import seal_endpoints as seal_endpoints
from .original_glance_members import (_normalized_outcome_material as _archive_normalized_material,
    _native_result_witness as _archive_result_witness)
_ARCHIVE_NORMALIZERS=tuple((f,f.__code__,f.__globals__,f.__name__,f.__defaults__,f.__kwdefaults__)
    for f in (_archive_normalized_material,_archive_result_witness))
_OPEN_ARCHIVE_LOCK=_LOCK

from core.coverage.ordinary_commit import (_capture_g_layout as _archive_capture_layout,
    _read_g_fields as _archive_read_fields,_check_g_layout as _archive_check_layout)
_OPEN_ARCHIVE_READERS=tuple((f,f.__code__,f.__globals__,f.__name__,f.__defaults__,f.__kwdefaults__)
    for f in (_archive_read_fields,_archive_check_layout))
_OPEN_ARCHIVE_MATERIAL_LAYOUT=_archive_capture_layout(_OriginalNormalizedMaterial,_MATERIAL_FIELDS)
_OPEN_ARCHIVE_MATERIAL_INIT=_OriginalNormalizedMaterial.__init__
_OPEN_ARCHIVE_MATERIAL_CODE=_OPEN_ARCHIVE_MATERIAL_INIT.__code__


def _define__archive_native_fields():
    readers=_OPEN_ARCHIVE_READERS
    def _archive_native_fields(value,layout):
        for function,code,namespace,name,defaults,keywords in readers:
            if (type(function) is not FunctionType or function.__code__ is not code
                    or function.__globals__ is not namespace or function.__defaults__ is not defaults
                    or function.__kwdefaults__ is not keywords or type(namespace) is not dict
                    or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                    or dict.get(namespace,name) is not function):
                raise ValueError('binary_archive_native_C_reader_changed')
        return readers[0][0](value,layout)
    return _archive_native_fields


_archive_native_fields=_define__archive_native_fields()
del _define__archive_native_fields

# The archive observes an OPEN original annotation; it cannot consume or finish it.
_OPEN_ARCHIVE_LAYOUTS = (
    _archive_capture_layout(_Capture, ('receipt','scope','issued','client','store','state')),
    _archive_capture_layout(_State, ('producer','failed','sealed','outcome','material','annotation','evidence')),
    _archive_capture_layout(_Annotation, ('capture','observation','origin','attempt_id','incoming',
        'material','history','outgoing','completed')))


def _define_original_open_binary_archive():
    layouts=_OPEN_ARCHIVE_LAYOUTS
    material_layout=_OPEN_ARCHIVE_MATERIAL_LAYOUT
    material_init=_OPEN_ARCHIVE_MATERIAL_INIT
    material_code=_OPEN_ARCHIVE_MATERIAL_CODE
    normalizers=tuple((*row,tuple(dict.items(row[5])) if row[5] is not None else (),
        row[0].__closure__,tuple(cell.cell_contents for cell in row[0].__closure__) if row[0].__closure__ is not None else ())
        for row in _ARCHIVE_NORMALIZERS)
    original_material_class=_OriginalNormalizedMaterial
    native_material_layout=_MATERIAL_LAYOUT
    layout_absent=_OPEN_ARCHIVE_READERS[0][0].__globals__['_ABSENT']
    ctor_defaults=material_init.__defaults__
    ctor_keywords=material_init.__kwdefaults__
    ctor_items=tuple(dict.items(ctor_keywords)) if ctor_keywords is not None else ()
    ctor_closure=material_init.__closure__
    ctor_cells=tuple(cell.cell_contents for cell in ctor_closure) if ctor_closure is not None else ()
    native_lock=_OPEN_ARCHIVE_LOCK
    def original_open_binary_archive(event, receipt, outcome, history):
        """Original observed return DATA, never completed A-F or G authority."""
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.ordinary_primary_native'),('_annotation_original', '_archive_native_fields', '_builtin_pin', '_closed_fields', '_identity_current', '_issue_objects', '_joined', '_material_objects', '_material_pin', '_material_pin_current', '_native_rows', '_no_other_family', '_objects_values', '_outcome_pin', '_outcome_pin_current', '_outcome_result', '_produced_identity', '_raw_current', '_raw_pointer_current', '_refused', '_registered', '_response_pin', '_result_value', 'original_open_binary_archive')):
            raise ValueError('binary_archive_native_definition_changed')
        if _LOCK is not native_lock:raise ValueError('binary_archive_native_lock_changed')
        for function,code,namespace,name,defaults,keywords,_items,_closure,_cells in normalizers:
            if (type(function) is not FunctionType or function.__code__ is not code
                    or function.__globals__ is not namespace or function.__defaults__ is not defaults
                    or function.__kwdefaults__ is not keywords or type(namespace) is not dict
                    or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                    or dict.get(namespace,name) is not function):
                raise ValueError('binary_archive_native_normalizer_changed')
        fields=((_binary_call_args:=(event,layouts[2])),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_archive_native_fields') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        capture=fields.get('capture')
        captured=((_binary_call_args:=(capture,layouts[0])),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_archive_native_fields') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        state=((_binary_call_args:=(captured.get('state'),layouts[1])),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_archive_native_fields') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if (captured.get('receipt') is not receipt or state.get('annotation') is not event
                or state.get('sealed') is not True or state.get('failed') is not None
                or state.get('evidence') is not None or state.get('outcome') is not outcome
                or fields.get('completed') is not False or fields.get('outgoing') is not None
                or not _no_other_family() or not ((_binary_call_args:=(capture,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_registered') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4] or not ((_binary_call_args:=(capture,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_identity_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                or not ((_binary_call_args:=(capture,event)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_annotation_original') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4] or not ((_binary_call_args:=(capture,outcome)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_produced_identity') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                or type(history) is not dict or ((_binary_call_args:=(outcome,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_outcome_result') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4].get('review_claims') is not history):
            raise ValueError('binary_archive_not_original_open_annotation')
        ((_binary_call_args:=(fields['material'],material_layout)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_archive_native_fields') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if (dict.get(normalizers[0][2],'_NormalizedOutcomeMaterial') is not original_material_class
                or type.__getattribute__(original_material_class,'__dict__').get('__init__') is not material_init
                or material_init.__code__ is not material_code):
            raise ValueError('binary_archive_native_material_constructor_changed')
        _normalized_outcome_material=normalizers[0][0]
        _native_result_witness=normalizers[1][0]
        after=((_archive_normalizer_args:=(outcome,)),(_archive_normalizer:=normalizers[0]),(_archive_normalizer[0](*_archive_normalizer_args) if (type(_archive_normalizer[0]) is FunctionType and _archive_normalizer[0].__code__ is _archive_normalizer[1] and _archive_normalizer[0].__globals__ is _archive_normalizer[2] and type(_archive_normalizer[2]) is dict and frozenset(map(id,map(type,dict.keys(_archive_normalizer[2])))).issubset((id(str),)) and dict.get(_archive_normalizer[2],_archive_normalizer[3]) is _archive_normalizer[0] and _archive_normalizer[0].__defaults__ is _archive_normalizer[4] and _archive_normalizer[0].__kwdefaults__ is _archive_normalizer[5] and (_archive_normalizer[5] is None or (type(_archive_normalizer[5]) is dict and len(_archive_normalizer[5])==len(_archive_normalizer[6]) and frozenset(map(id,map(type,dict.keys(_archive_normalizer[5])))).issubset((id(str),)) and all([dict.get(_archive_normalizer[5],_archive_key) is _archive_value for _archive_key,_archive_value in _archive_normalizer[6]]))) and _archive_normalizer[0].__closure__ is _archive_normalizer[7] and (_archive_normalizer[7] is None or (len(_archive_normalizer[7])==len(_archive_normalizer[8]) and all([_archive_cell.cell_contents is _archive_value for _archive_cell,_archive_value in zip(_archive_normalizer[7],_archive_normalizer[8])])))) and (type(original_material_class) is type and dict.get(normalizers[0][2],'_NormalizedOutcomeMaterial') is original_material_class and original_material_class is material_layout[0] and type.__getattribute__(original_material_class,'__mro__') is material_layout[2] and type.__getattribute__(original_material_class,'__dict__').get('__dict__') is material_layout[3] and all([type.__getattribute__(_archive_base,'__dict__').get(_archive_name,layout_absent) is _archive_original for _archive_base,_archive_name,_archive_original in material_layout[5]]) and type.__getattribute__(original_material_class,'__dict__').get('__init__') is material_init and material_init.__code__ is material_code and material_init.__defaults__ is ctor_defaults and material_init.__kwdefaults__ is ctor_keywords and (ctor_keywords is None or (type(ctor_keywords) is dict and len(ctor_keywords)==len(ctor_items) and frozenset(map(id,map(type,dict.keys(ctor_keywords)))).issubset((id(str),)) and all([dict.get(ctor_keywords,_archive_key) is _archive_value for _archive_key,_archive_value in ctor_items]))) and material_init.__closure__ is ctor_closure and (ctor_closure is None or (len(ctor_closure)==len(ctor_cells) and all([_archive_cell.cell_contents is _archive_value for _archive_cell,_archive_value in zip(ctor_closure,ctor_cells)])))) else (_ for _ in ()).throw(ValueError('binary_archive_original_normalizer_changed'))))[2]
        original=((_binary_call_args:=(fields['material'],native_material_layout)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_closed_fields') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        values=((_binary_call_args:=(after,native_material_layout)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_closed_fields') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        result=((_binary_call_args:=(outcome,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_outcome_result') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if (values['fields_witness']!=original['fields_witness']
                or values['opaque'] is not original['opaque']
                or ((_archive_normalizer_args:=({k: v for k, v in result.items() if k not in ('review_claims', 'binary_review_binding')},)),(_archive_normalizer:=normalizers[1]),(_archive_normalizer[0](*_archive_normalizer_args) if (type(_archive_normalizer[0]) is FunctionType and _archive_normalizer[0].__code__ is _archive_normalizer[1] and _archive_normalizer[0].__globals__ is _archive_normalizer[2] and type(_archive_normalizer[2]) is dict and frozenset(map(id,map(type,dict.keys(_archive_normalizer[2])))).issubset((id(str),)) and dict.get(_archive_normalizer[2],_archive_normalizer[3]) is _archive_normalizer[0] and _archive_normalizer[0].__defaults__ is _archive_normalizer[4] and _archive_normalizer[0].__kwdefaults__ is _archive_normalizer[5] and (_archive_normalizer[5] is None or (type(_archive_normalizer[5]) is dict and len(_archive_normalizer[5])==len(_archive_normalizer[6]) and frozenset(map(id,map(type,dict.keys(_archive_normalizer[5])))).issubset((id(str),)) and all([dict.get(_archive_normalizer[5],_archive_key) is _archive_value for _archive_key,_archive_value in _archive_normalizer[6]]))) and _archive_normalizer[0].__closure__ is _archive_normalizer[7] and (_archive_normalizer[7] is None or (len(_archive_normalizer[7])==len(_archive_normalizer[8]) and all([_archive_cell.cell_contents is _archive_value for _archive_cell,_archive_value in zip(_archive_normalizer[7],_archive_normalizer[8])])))) else (_ for _ in ()).throw(ValueError('binary_archive_original_normalizer_changed'))))[2]!=original['without_runtime_history']
                or ((_archive_normalizer_args:=(fields['incoming'],)),(_archive_normalizer:=normalizers[1]),(_archive_normalizer[0](*_archive_normalizer_args) if (type(_archive_normalizer[0]) is FunctionType and _archive_normalizer[0].__code__ is _archive_normalizer[1] and _archive_normalizer[0].__globals__ is _archive_normalizer[2] and type(_archive_normalizer[2]) is dict and frozenset(map(id,map(type,dict.keys(_archive_normalizer[2])))).issubset((id(str),)) and dict.get(_archive_normalizer[2],_archive_normalizer[3]) is _archive_normalizer[0] and _archive_normalizer[0].__defaults__ is _archive_normalizer[4] and _archive_normalizer[0].__kwdefaults__ is _archive_normalizer[5] and (_archive_normalizer[5] is None or (type(_archive_normalizer[5]) is dict and len(_archive_normalizer[5])==len(_archive_normalizer[6]) and frozenset(map(id,map(type,dict.keys(_archive_normalizer[5])))).issubset((id(str),)) and all([dict.get(_archive_normalizer[5],_archive_key) is _archive_value for _archive_key,_archive_value in _archive_normalizer[6]]))) and _archive_normalizer[0].__closure__ is _archive_normalizer[7] and (_archive_normalizer[7] is None or (len(_archive_normalizer[7])==len(_archive_normalizer[8]) and all([_archive_cell.cell_contents is _archive_value for _archive_cell,_archive_value in zip(_archive_normalizer[7],_archive_normalizer[8])])))) else (_ for _ in ()).throw(ValueError('binary_archive_original_normalizer_changed'))))[2]!=original['result_witness']):
            raise ValueError('binary_archive_model_material_changed')
        incoming_pin=((_binary_call_args:=(fields['incoming'],)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_builtin_pin') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        outcome_pin=((_binary_call_args:=(outcome,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_outcome_pin') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        objects=((_binary_call_args:=(after,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_material_objects') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        material_pin=((_binary_call_args:=(after,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_material_pin') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        rows=((_binary_call_args:=(capture,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_joined') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if len(rows)!=1 or not ((_binary_call_args:=(capture,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_raw_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
            raise ValueError('binary_archive_not_one_fresh_native_return')
        identities=tuple(((_binary_call_args:=(identity,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_builtin_pin') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4] for identity,accepted in rows[0][5])
        if not identities:raise ValueError('binary_archive_no_original_response_identity')
        # All serialization/hash work above is outside the native semantic lock.
        with _LOCK:
            if (type(_ANNOTATIONS) is not dict or any(type(k) is not int for k in dict.keys(_ANNOTATIONS))
                    or type(_OUTCOMES) is not dict or any(type(k) is not int for k in dict.keys(_OUTCOMES))
                    or not ((_binary_call_args:=(capture,event)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_annotation_original') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                    or not ((_binary_call_args:=(outcome,outcome_pin,objects)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_outcome_pin_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                    or not ((_binary_call_args:=(after,material_pin,objects)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_material_pin_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                    or ((_binary_call_args:=(fields['incoming'],)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_builtin_pin') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]!=incoming_pin
                    or ((_binary_call_args:=(captured['state'],layouts[1])),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_archive_native_fields') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4].get('annotation') is not event
                    or ((_binary_call_args:=(event,layouts[2])),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.ordinary_primary_native','_archive_native_fields') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4].get('completed') is not False):
                raise ValueError('binary_archive_open_annotation_race')
        return (capture,event,fields['material'],rows[0],identities,outcome_pin)
    return original_open_binary_archive


original_open_binary_archive=_define_original_open_binary_archive()
del _define_original_open_binary_archive

_ORIGINAL_BINARY_ENDPOINT_BINDINGS=_seal_binary_endpoint_catalog(('_closed_fields','_registered','_identity_current','_annotation_original','_produced_identity','_raw_current','_joined','_builtin_pin','_outcome_pin','_outcome_pin_current','_material_objects','_material_pin_current','_material_pin','_outcome_result','_archive_native_fields','original_open_binary_archive','_issue_objects','_native_rows','_no_other_family','_objects_values','_raw_pointer_current','_refused','_response_pin','_result_value'))
