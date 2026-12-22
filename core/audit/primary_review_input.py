"""Pre-dispatch primary source bindings for normal initial assessments.

This transient receipt records the source actually supplied. It cannot restore
an owner, acknowledge a review, or grant proof or reference applicability.
"""
import sys
from types import CodeType as _BinaryCodeType, FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import SEALED_CHECKER as _BINARY_CHECKER_BINDING, SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING, PEERS as _BINARY_ENDPOINT_PEERS

from dataclasses import dataclass, field
from pathlib import Path
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event, Lock, RLock, get_ident
from weakref import ref
from typing import TYPE_CHECKING
if TYPE_CHECKING is True:
    _binary_call_kwargs = {}  # type: dict[str, object]
_active_primary = ContextVar("active_initial_primary_input", default=None)
class _DeliveryLog:
    def __init__(self):
        self.lock = Lock()
        self.rows = ()
        self.sealed = False
        self.invalidated = Event()
        self.native_return = None
        self.native_capture = None


# Private identity registries. Decoded fields/dataclass copies never enroll.
_ISSUED_INPUTS = {}  # type: dict[int, dict[str, object]]
_OWNER_INPUTS = {}  # type: dict[int, tuple[ref[object], int]]
_ISSUED_LOCK = RLock()
_active_formatter = ContextVar("original_primary_formatter",default=None)


@dataclass(frozen=True,eq=False)
class _InputBinding:
    snapshot: tuple
    primitive: tuple
    invalidation_flag: object


@dataclass(frozen=True,eq=False)
class _OriginalFormatterEvent:
    values: tuple


def _snapshot_input(receipt):
    return tuple(getattr(receipt,name) for name in (
        "runtime","config","context","material","origin","owner","source",
        "client","unit_lease","target_value","out_value","qualification",
        "constructor_context","constructor_definition","deliveries"))


def _source_fingerprint(value):
    from .refutation_source import SourceIdentity
    if type(value) is not SourceIdentity or type(value.sha256) is not str or type(value.version) is not tuple:
        return None
    if any(type(part) is not int for part in value.version):
        return None
    return value.sha256,tuple(part for part in value.version)


def _primitive_binding(receipt):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_primary_primitive', 'is_binary_source')):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_primary_primitive', 'is_binary_source')):
        raise ValueError('original_binary_endpoint_definition_changed')
    owner=receipt.owner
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
    if ((_binary_call_args:=(receipt.source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','is_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_primary_primitive',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        return ((_binary_call_args:=(receipt,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_primary_primitive') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    origin=receipt.origin
    source=receipt.source
    required = owner.primary_input_required
    if type(required) is not bool:
        return None
    return (required,owner.registry,owner.config,owner.occurrence,owner.generation,
        owner.pass_id,owner.attempt_id,str(owner.target_root),str(owner.out_dir),
        origin.pass_id,origin.file,origin.function,origin.line_start,origin.line_end,
        _source_fingerprint(origin.source_identity),source.root_label,str(source.root),
        source.file,_source_fingerprint(source.source_identity))


def _issued(receipt):
    if type(receipt) is not PrimaryReviewInput:
        return None
    with _ISSUED_LOCK:
        state=_ISSUED_INPUTS.get(id(receipt))
        if state is None or state["original"]() is not receipt:
            return None
        binding=state["binding"]()
        if (type(binding) is not _InputBinding or receipt._binding is not binding
                or binding.primitive is None):
            return None
        # Binding is owned strongly by receipt, weakly by registry: no global
        # registry->runtime->receipt cycle retains ended runs.
        if (any(a is not b for a,b in zip(_snapshot_input(receipt),binding.snapshot))
                or _primitive_binding(receipt)!=binding.primitive):
            return None
        return state


def _issue_original_input(receipt):
    # Called only by the real source reader after original owner/source checks.
    if type(receipt) is not PrimaryReviewInput or type(receipt._binding) is not _InputBinding:
        return False
    owner=receipt.owner
    key=id(receipt)
    owner_key=id(owner)
    def owner_gone(original):
        with _ISSUED_LOCK:
            value=_OWNER_INPUTS.get(owner_key)
            if value is not None and value[0] is original:
                _OWNER_INPUTS.pop(owner_key,None)
    def input_gone(original):
        with _ISSUED_LOCK:
            value=_ISSUED_INPUTS.get(key)
            if value is not None and value["original"] is original:
                _ISSUED_INPUTS.pop(key,None)
        # Owner one-use is retained until the original owner itself is gone.
    with _ISSUED_LOCK:
        if owner_key in _OWNER_INPUTS or key in _ISSUED_INPUTS:
            return False
        _OWNER_INPUTS[owner_key]=(ref(owner,owner_gone),key)
        _ISSUED_INPUTS[key]={"original":ref(receipt,input_gone),
            "binding":ref(receipt._binding),
            "active":False,"retired":False,
            "invalid":False,"formatter_claimed":False,"formatter_done":False,
            "event":None,"event_values":None,"committed":False,
            "event_flag":ref(receipt._binding.invalidation_flag)}
    return True


def _dispatch_state(receipt):
    state=_issued(receipt)
    if (state is None or _active_primary.get() is not receipt
            or not state["active"] or state["retired"] or state["invalid"]
            or receipt.deliveries.sealed is not False
            or receipt.deliveries.invalidated is not state["event_flag"]()
            or type(state["event_flag"]()) is not Event
            or Event.is_set(state["event_flag"]()) is not False):
        return None
    return state


@contextmanager
def primary_input_scope(receipt):
    if type(receipt) is not PrimaryReviewInput or not receipt.current(receipt.context):
        raise SourceFoundationUnavailable("original_primary_input_not_issued_or_current")
    with _RUN_OWNER_LOCK,receipt.owner.registry.lock:
        # Preserve refusal of an already-used receipt before owner helpers run.
        with _ISSUED_LOCK:
            state=_issued(receipt)
            if (state is None or state["active"] or state["retired"]
                    or not receipt.owner.registry.active):
                raise SourceFoundationUnavailable("original_primary_dispatch_already_used")
        # Owner checks can acquire the panel lock. Do not retain the input
        # registry lock across them: panel-side allocations can run weakref
        # cleanup which needs that registry lock on another worker.
        if (not receipt.owner.registry.active
                or not _original_owner_current(receipt.owner)):
            raise SourceFoundationUnavailable("original_primary_dispatch_already_used")
        with _ISSUED_LOCK:
            state=_issued(receipt)
            if (state is None or state["active"] or state["retired"]
                    or not receipt.owner.registry.active):
                raise SourceFoundationUnavailable("original_primary_dispatch_already_used")
            state["active"]=True
            original_state=state
            original_binding=state["binding"]()
    token=_active_primary.set(receipt)
    try:
        from .ordinary_primary_native import original_ordinary_capture
        from .ordinary_warm_cache import original_warm_capture
        with original_ordinary_capture(receipt), original_warm_capture(receipt):
            yield
    except BaseException as original_failure:
        # Observe the ORIGINAL failed formatted invocation before normal scope
        # retirement. This creates no completion and never keeps dispatch open.
        try:
            from .failed_review_recovery import record_original_failed_delivery
            record_original_failed_delivery(receipt,original_failure)
        except BaseException as observation_error:
            from .ordinary_primary_publication import _protected
            if _protected(observation_error) and not _protected(original_failure):
                raise
            try:
                BaseException.add_note(original_failure,'Original failed-delivery custody observation unavailable')
            except BaseException:
                pass
        raise
    finally:
        try:
            _active_primary.reset(token)
        finally:
            with _ISSUED_LOCK:
                state=_ISSUED_INPUTS.get(id(receipt))
                if state is original_state and state["original"]() is receipt:
                    if _issued(receipt) is None:
                        state["invalid"]=True
                        if type(original_binding.invalidation_flag) is Event:
                            Event.set(original_binding.invalidation_flag)
                    state["active"]=False
                    state["retired"]=True
                    original_log=original_binding.snapshot[-1]
                    if type(original_log) is _DeliveryLog:
                        original_log.sealed=True


def native_primary_input(ctx):
    receipt=_active_primary.get()
    if receipt is None:
        return None
    if (type(receipt) is not PrimaryReviewInput or receipt.context is not ctx
            or not receipt.dispatch_current(ctx)):
        raise SourceFoundationUnavailable("selected_original_source_input_stale")
    return receipt




@contextmanager
def original_primary_formatting(receipt,ctx):
    # One real formatter transaction inside the original dispatch. The sink is
    # handed only to actual format_context_for_prompt by original make_review_fn.
    if not receipt.dispatch_current(ctx):
        raise SourceFoundationUnavailable("original_formatter_input_unavailable")
    marker=object()
    with _ISSUED_LOCK:
        state=_dispatch_state(receipt)
        if state is None or state["formatter_claimed"]:
            raise SourceFoundationUnavailable("original_formatter_already_used")
        state["formatter_claimed"]=True
        state["formatter_marker"]=marker
    token=_active_formatter.set((receipt,marker))
    def sink(event):
        active=_active_formatter.get()
        if (active is None or active[0] is not receipt or active[1] is not marker
                or type(event) is not dict):
            raise SourceFoundationUnavailable("original_formatter_sink_not_active")
        with _ISSUED_LOCK:
            state=_dispatch_state(receipt)
            if state is None or state["event"] is not None:
                raise SourceFoundationUnavailable("original_formatter_event_repeated")
            if (len(event)!=4 or any(type(key) is not str for key in event)
                    or set(event)!={"version","source_material","prompt_sha256","complete"}):
                raise SourceFoundationUnavailable("original_formatter_event_shape")
            material=event["source_material"];digest=event["prompt_sha256"]
            if (type(material) is not tuple or len(material)!=5
                    or any(type(value) is not (int if index==2 else str) for index,value in enumerate(material))
                    or type(digest) is not str or len(digest)!=64
                    or any(char not in "0123456789abcdef" for char in digest)
                    or type(event["version"]) is not int or event["version"]!=1
                    or type(event["complete"]) is not bool):
                raise SourceFoundationUnavailable("original_formatter_event_value")
            values=(1,material,digest,event["complete"])
            original=_OriginalFormatterEvent(values)
            state["event"]=ref(original)
            state["event_values"]=values
            return original
    completed=False
    try:
        yield sink
        completed=True
    finally:
        try:
            _active_formatter.reset(token)
        finally:
            with _ISSUED_LOCK:
                state=_issued(receipt)
                if state is not None:
                    state["formatter_done"]=completed
                    if not completed:
                        state["invalid"]=True
                        state["event_flag"]().set()


def record_primary_delivery(receipt,ctx,prompt,event=None,*,formatting_ctx=None,
                            format_material=None,rendered_rows=None):
    from hashlib import sha256
    if (type(receipt) is not PrimaryReviewInput or receipt.context is not ctx
            or type(prompt) is not str or not receipt.dispatch_current(ctx)):
        return False
    if type(rendered_rows) not in (list,tuple) or len(rendered_rows)!=1:
        return False
    row=rendered_rows[0]
    with _ISSUED_LOCK:
        state=_dispatch_state(receipt)
        if (state is None or not state["formatter_done"] or state["committed"]
                or state["event"] is None or row is not state["event"]()
                or type(row) is not _OriginalFormatterEvent):
            return False
        values=row.values
        source_matches=(values==state["event_values"]
            and values[0]==1 and values[1]==receipt.material
            and values[2]==sha256(prompt.encode("utf-8")).hexdigest()
            and values[3] is True and format_material is receipt.material
            and _material(formatting_ctx)==receipt.material
            and _material(ctx)==receipt.material)
        if not source_matches:
            state["invalid"]=True
            state["event_flag"]().set()
            return False
        state["committed"]=True
        receipt.deliveries.rows=((values[2],True),)
        return True


def _primary_delivery_complete(receipt):
    if (type(receipt) is not PrimaryReviewInput
            or not receipt.dispatch_current(receipt.context)):
        return False
    with _ISSUED_LOCK:
        state=_dispatch_state(receipt)
        return (state is not None and state["committed"] and not state["invalid"]
            and receipt.deliveries.sealed is False
            and receipt.deliveries.invalidated is state["event_flag"]()
            and type(state["event_flag"]()) is Event
            and Event.is_set(state["event_flag"]()) is False
            and receipt.deliveries.rows==((state["event_values"][2],True),))


def _primary_delivery_observation(receipt):
    with _ISSUED_LOCK:
        state=_issued(receipt)
        return ({"recorded":state["committed"],"invalidated":(state["invalid"]
                 or type(state["event_flag"]()) is not Event
                 or Event.is_set(state["event_flag"]()) is not False
                 or receipt.deliveries.invalidated is not state["event_flag"]()
                 or receipt.deliveries.sealed is not state["retired"]),
                 "dispatch_retired":state["retired"],"authority":False}
                if state is not None else None)


from .assessment_publication import AssessmentOwner, _RUN_OWNER_LOCK
from .knowledge_requests import KnowledgeOrigin
from .refutation_source import capture_source_identity
from .review_input_scope import CapturedReviewInput

_FIELDS = ("file", "function", "line_start", "source", "language")


def _material(ctx):
    if type(ctx) is not dict:
        return None
    values = tuple(ctx.get(name) for name in _FIELDS)
    try:
        source_bytes = len(values[3].encode("utf-8")) if type(values[3]) is str else 0
    except UnicodeError:
        return None
    if (any(type(value) is not str for index, value in enumerate(values) if index != 2)
            or type(values[2]) is not int or values[2] < 0
            or values[2] == 0 and ctx.get("is_binary") is not True
            or not values[3] or source_bytes > 256 * 1024):
        return None
    return values



# Constructor dispatch context requires the ordinary declaration contract.
# A separately measured lexical method supplies source only; caller, alias and
# argument-flow obligations never acquire authority from that measurement.
def _constructor_binding_current(receipt, ctx):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_input_current', 'is_binary_source')):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_input_current', 'is_binary_source')):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('is_binary_source',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    if ((_binary_call_args:=(receipt.source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','is_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_input_current',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        return (receipt.constructor_definition is None and receipt.constructor_context is None
            and "_constructor_context_frame" not in ctx and "class_references" not in ctx
            and ((_binary_call_args:=(receipt.source,ctx)),(_binary_call_kwargs:={'physical':False}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_input_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4])
    definition=receipt.constructor_definition
    if ("_constructor_context_frame" in ctx or "class_references" in ctx
            or receipt.constructor_context is not None):
        return False
    if ctx.get("function")!="__init__":
        return definition is None
    from .constructor_definition_input import ConstructorDefinitionInput, ConstructorMethodInput
    if type(definition) is ConstructorMethodInput:
        return (definition.matches(ctx, receipt.source.root)
            and definition.source_identity == receipt.source.source_identity
            and type(ctx.get("callers", [])) in (list, tuple))
    return (type(definition) is ConstructorDefinitionInput
        and definition.matches(ctx,receipt.source.root)
        and definition.source_identity==receipt.source.source_identity
        and type(ctx.get("callers",[])) in (list,tuple) and not ctx.get("callers",[]))


def _bind_constructor_input(receipt):
    return _constructor_binding_current(receipt,receipt.context)


def _original_owner_current(owner):
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    return _PANEL_LOOKUP_BINDING[2]('original_assessment_owner_current')(owner)


def _original_owner_retired_current(owner):
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    return _PANEL_LOOKUP_BINDING[2]('original_assessment_owner_retired_current')(owner)


# ── Retired-custody window ──────────────────────────────────────────────
# While a run's final-status rejournal pass appends corrective rows, the
# published-input identity check swaps its three end-of-run liveness terms
# for a membership-only owner custody read. That swap is a grant, and a
# writable config flag is not proof of issued authority — so the tolerance
# is bound to an opaque token window that only the orchestrator's two
# anchored rejournal call sites can open, spendable only on the thread
# that opened it. The anchor is single-shot at orchestrator import; the
# token never leaves the opening call site's frame.
_REJOURNAL_CUSTODY_ANCHOR = []  # type: list[tuple[dict[str, object], _BinaryCodeType, _BinaryCodeType]]
_REJOURNAL_CUSTODY_WINDOWS = {}  # type: dict[int, tuple[ref[object], object, int]]
_REJOURNAL_CUSTODY_LOCK = Lock()


def anchor_rejournal_custody_callers(codes):
    """Single-shot: seal the two authorized rejournal caller code objects.

    Accepted only once, from core.audit.orchestrator module level, with the
    code objects of the two functions that wrap the rejournal pass. The
    anchored module globals join the caller proof, so a foreign function
    compiled to a matching name can never open the window.
    """
    caller = sys._getframe(1)
    if (_REJOURNAL_CUSTODY_ANCHOR
            or caller.f_code.co_name != '<module>'
            or caller.f_globals.get('__name__') != 'core.audit.orchestrator'
            or type(codes) is not tuple or len(codes) != 2
            or type(codes[0]) is not _BinaryCodeType
            or type(codes[1]) is not _BinaryCodeType
            or codes[0].co_name != '_run_audit_body'
            or codes[1].co_name != '_sigterm_salvage'):
        raise ValueError('rejournal_custody_anchor_refused')
    _REJOURNAL_CUSTODY_ANCHOR.append((caller.f_globals, codes[0], codes[1]))


def open_retired_custody_window(config):
    """Issue the retirement-tolerance token for ``config``; caller-proven.

    Only the anchored orchestrator call sites — proven by frame code AND
    anchored module-globals identity, never by name — may open. One window
    per config at a time; the returned opaque token is the only value
    ``close_retired_custody_window`` accepts back.
    """
    if not _REJOURNAL_CUSTODY_ANCHOR:
        raise ValueError('rejournal_custody_anchor_missing')
    anchored_globals, body_code, salvage_code = _REJOURNAL_CUSTODY_ANCHOR[0]
    caller = sys._getframe(1)
    if (caller.f_globals is not anchored_globals
            or (caller.f_code is not body_code
                and caller.f_code is not salvage_code)):
        raise ValueError('rejournal_retired_custody_not_original_caller')
    token = object()
    with _REJOURNAL_CUSTODY_LOCK:
        if id(config) in _REJOURNAL_CUSTODY_WINDOWS:
            raise ValueError('rejournal_retired_custody_window_already_open')
        _REJOURNAL_CUSTODY_WINDOWS[id(config)] = (ref(config), token, get_ident())
    return token


def close_retired_custody_window(config, token):
    """Retire the window; a wrong config, wrong token or no window refuses."""
    with _REJOURNAL_CUSTODY_LOCK:
        row = _REJOURNAL_CUSTODY_WINDOWS.get(id(config))
        if row is None or row[0]() is not config or row[1] is not token:
            raise ValueError('rejournal_retired_custody_close_refused')
        del _REJOURNAL_CUSTODY_WINDOWS[id(config)]


def _retired_custody_window_active(config):
    # Config-identity bound (the weakref disproves id reuse) and spendable
    # only on the opening thread — the rejournal pass runs synchronously on
    # the thread that opened the window.
    with _REJOURNAL_CUSTODY_LOCK:
        row = _REJOURNAL_CUSTODY_WINDOWS.get(id(config))
    return (row is not None and row[0]() is config
            and row[2] == get_ident())


@dataclass(frozen=True)
class PrimaryReviewInput:
    runtime: object
    config: object
    context: dict
    material: tuple
    origin: KnowledgeOrigin
    owner: AssessmentOwner
    source: CapturedReviewInput
    client: object
    unit_lease: object
    target_value: object
    out_value: object
    qualification: str = ""
    constructor_context: object = None
    constructor_definition: object = None
    deliveries: object = field(default_factory=_DeliveryLog, compare=False)
    _binding: object = field(default=None,init=False,repr=False,compare=False)

    def lifetime_current(self, ctx):
        from .orchestrator import is_shutdown_requested
        return (ctx is self.context and _material(ctx) == self.material
                and _constructor_binding_current(self, ctx)
                and ctx.get("function_qualified", "") == self.qualification
                and self.config.llm_budget_client is self.client
                and self.config.target_path == self.target_value and self.config.out_dir == self.out_value
                and not self.config._verdicts_finalized and not is_shutdown_requested()
                and (self.unit_lease is None or not self.unit_lease.closed.is_set())
                and not self.runtime._closed and self.owner.registry.active
                and self.owner.registry is self.runtime._assessment_owners and self.owner.config is self.config
                and _original_owner_current(self.owner))

    def dispatch_current(self, ctx):
        # Physical source measurement is outside semantic locks. An invalidation
        # or retirement during that measurement must win the final pure check.
        if _dispatch_state(self) is None or not self.current(ctx):
            return False
        with _RUN_OWNER_LOCK,self.owner.registry.lock,self.runtime._lock:
            if not original_input_lifetime_current(self,ctx):
                return False
            # Retirement/invalidation must still win the final registry CAS.
            with _ISSUED_LOCK:
                state = _dispatch_state(self)
                return (state is not None and self.owner.registry.active
                    and not self.runtime._closed)

    def current(self, ctx):
        from .orchestrator import is_shutdown_requested
        if (_issued(self) is None or not self.lifetime_current(ctx) or ctx is not self.context or _material(ctx) != self.material
                or self.config.llm_budget_client is not self.client
                or not original_input_physical_current(self)
                or self.config._verdicts_finalized or is_shutdown_requested()
                or self.unit_lease is not None and self.unit_lease.closed.is_set()
                ):
            return False
        if self.constructor_context is not None and not self.constructor_context.current(ctx, self.source.root):
            return False
        with _RUN_OWNER_LOCK, self.owner.registry.lock, self.runtime._lock:
            return (not self.runtime._closed and self.owner.registry.active
                and self.owner.registry is self.runtime._assessment_owners
                and self.owner.config is self.config
                and _original_owner_current(self.owner)
                and self.lifetime_current(ctx))


def capture_primary_review_input(runtime, config, ctx, origin, owner):
    """Capture only before dispatch; missing or altered input stays unavailable."""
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('original_binary_source',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    from .orchestrator import _raw_ihv_review_source
    material = _material(ctx)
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('original_binary_source',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    from .binary_review_scope import BinaryKnowledgeOrigin
    if type(origin) is BinaryKnowledgeOrigin:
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('original_binary_source',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        source = ((_binary_call_args:=(runtime,config,ctx,origin,owner)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','original_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if source is None or material is None or material[:3] != owner.occurrence:
            return None
        receipt = PrimaryReviewInput(runtime,config,ctx,material,origin,owner,source,
            config.llm_budget_client,runtime._unit_lease.get(),config.target_path,config.out_dir)
        primitive=_primitive_binding(receipt)
        if primitive is None:
            return None
        object.__setattr__(receipt,"_binding",_InputBinding(
            _snapshot_input(receipt),primitive,receipt.deliveries.invalidated))
        if not _bind_constructor_input(receipt) or not _issue_original_input(receipt):
            return None
        return receipt if receipt.current(ctx) else None
    if (material is None or type(origin) is not KnowledgeOrigin or type(owner) is not AssessmentOwner
            or origin.source_identity is None or owner.registry is not runtime._assessment_owners
            or owner.occurrence != (origin.file, origin.function, origin.line_start)
            or owner.pass_id != origin.pass_id or owner.config is not config
            or material[:3] != (origin.file, origin.function, origin.line_start)):
        return None
    root = Path(config.target_path).resolve()
    raw = _raw_ihv_review_source(material[3], origin.line_start)
    if (not raw or capture_source_identity(root, origin.file, excerpt=raw,
            line_start=origin.line_start) != origin.source_identity):
        return None
    if "_constructor_context_frame" in ctx or "class_references" in ctx:
        return None
    definition=None
    if ctx.get("function")=="__init__":
        # A real source read, never a supplied context token/row capability.
        from .constructor_definition_input import (
            capture_constructor_definition, capture_constructor_method,
        )
        if ctx.get("function_qualified"):
            if type(ctx.get("callers", [])) not in (list, tuple):
                return None
            definition = capture_constructor_method(root, origin.file, origin.line_start,
                qualified_name=ctx["function_qualified"])
        else:
            if type(ctx.get("callers", [])) not in (list, tuple) or ctx.get("callers", []):
                return None
            definition = capture_constructor_definition(root, origin.file, origin.line_start)
        if definition is None or definition.source_identity!=origin.source_identity:
            return None
    constructor = None
    qualification = ctx.get("function_qualified", "")
    if (type(qualification) is not str or len(qualification) > 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in qualification)):
        return None
    receipt = PrimaryReviewInput(runtime, config, ctx, material, origin, owner,
        CapturedReviewInput("target", root, origin.file, origin.source_identity),
        config.llm_budget_client, runtime._unit_lease.get(), config.target_path, config.out_dir,
        qualification=qualification, constructor_context=constructor,
        constructor_definition=definition)
    object.__setattr__(receipt,"_binding",_InputBinding(
        _snapshot_input(receipt),_primitive_binding(receipt),receipt.deliveries.invalidated))
    if not _bind_constructor_input(receipt) or not _issue_original_input(receipt):
        return None
    return receipt if receipt.current(ctx) else None



class SourceFoundationUnavailable(ValueError):
    pass


_selected_runtime=ContextVar("selected_original_source_invocation",default=None)


class _SelectedInvocation:
    def __init__(self,runtime,wrapper,context):
        self.runtime=runtime;self.wrapper=wrapper;self.context=context;self.claimed=False


@contextmanager
def selected_original_source_runtime(runtime,wrapper,context):
    selection=_SelectedInvocation(runtime,wrapper,context)
    token=_selected_runtime.set(selection)
    try:yield
    finally:_selected_runtime.reset(token)


def claim_selected_original_source_runtime(runtime,wrapper,context):
    selection=_selected_runtime.get()
    with _ISSUED_LOCK:
        if (type(selection) is not _SelectedInvocation or selection.claimed
                or selection.runtime is not runtime or selection.wrapper is not wrapper
                or selection.context is not context):return False
        selection.claimed=True
        return True


def _selected_runtime_view():
    selection=_selected_runtime.get()
    return selection.runtime if type(selection) is _SelectedInvocation else None


@contextmanager
def suspend_primary_input():
    original=_active_primary.set(None)
    formatter=_active_formatter.set(None)
    try:yield
    finally:
        try:_active_formatter.reset(formatter)
        finally:_active_primary.reset(original)


def original_input_lifetime_current(receipt,ctx):
    # Pure final CAS check only. Source measurement remains outside owner locks.
    return (_issued(receipt) is not None and receipt.context is ctx
        and receipt.lifetime_current(ctx))


def _original_dispatch_lifetime_current(receipt,ctx):
    # Pure original identity/lifetime CAS. This does NOT measure physical source.
    return (_dispatch_state(receipt) is not None
        and original_input_lifetime_current(receipt,ctx))


def original_primary_admission_current(receipt,ctx):
    # Called only after outside-lock measurement by actual native admission.
    # Exact original formatter commitment is required, not caller row truth.
    if not _original_dispatch_lifetime_current(receipt,ctx):
        return False
    with _ISSUED_LOCK:
        state=_dispatch_state(receipt)
        if not (state is not None and state["committed"] and not state["invalid"]
                and state["event_values"] is not None
                and receipt.deliveries.rows==((state["event_values"][2],True),)):
            return False
        from .ordinary_primary_publication import _original_scalar_reference_endpoint
        original=_original_scalar_reference_endpoint('original_scalar_reference_admission_current')
        return original(receipt,ctx,state['event_values'],state['formatter_marker'])


def _require_completion_or_publication(*args, **kwargs):
    # Default/unselected foundation remains unsupported. Only the actual
    # private G processor+writer+durable-commit family may satisfy this.
    from .ordinary_primary_publication import require_original_completion_or_publication
    if len(args) != 1 or kwargs:
        raise SourceFoundationUnavailable("source_only_foundation_has_no_completion_or_publication")
    return require_original_completion_or_publication(args[0])



def original_published_input_identity_current(receipt,ctx):
    """Pure original source identity after dispatch retirement, never a grant.

    Only the private canonical publication registry may use this phase reader;
    physical recapture and its own exact receipt are additionally mandatory.
    It preserves issued identity and formatter outcome while allowing normal
    sealing/lease closure. Invalidation, replacement and owner changes deny.

    While the run's own final-status rejournal pass is active (the config's
    retired-custody window — an opaque token issued only to the
    orchestrator's two anchored rejournal call sites, spendable only on the
    thread that opened it), the normal end-of-run retirement terms — runtime
    closure, registry deactivation and the owner's active-registry custody —
    are replaced by a membership-only owner custody check. Verdict
    finalisation and shutdown still deny: retirement tolerance never
    outlives the process decision.
    """
    from .orchestrator import is_shutdown_requested
    state=_issued(receipt)
    if (state is None or state["invalid"] or not state["committed"]
            or not state["formatter_done"]
            or Event.is_set(state["event_flag"]())
            or receipt.context is not ctx or _material(ctx)!=receipt.material
            or not _constructor_binding_current(receipt,ctx)
            or ctx.get("function_qualified","")!=receipt.qualification
            or receipt.config.llm_budget_client is not receipt.client
            or receipt.config.target_path!=receipt.target_value
            or receipt.config.out_dir!=receipt.out_value
            or receipt.config._verdicts_finalized or is_shutdown_requested()
            or receipt.owner.registry is not receipt.runtime._assessment_owners
            or receipt.owner.config is not receipt.config):
        return False
    if _retired_custody_window_active(receipt.config):
        return _original_owner_retired_current(receipt.owner)
    return (not receipt.runtime._closed
            and receipt.owner.registry.active
            and _original_owner_current(receipt.owner))


# Both domains retain physical I/O outside semantic owner locks.
def original_input_physical_current(receipt):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_input_current', 'binary_input_target', 'is_binary_source')):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_input_current', 'binary_input_target', 'is_binary_source')):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('is_binary_source',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    if ((_binary_call_args:=(receipt.source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','is_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_input_target',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        target=((_binary_call_args:=(receipt.source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_input_target') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_input_current',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        return (target is not None and Path(receipt.config.target_path).resolve()==Path(target)
            and ((_binary_call_args:=(receipt.source,receipt.context)),(_binary_call_kwargs:={'physical':True}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_input_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4])
    return (Path(receipt.config.target_path).resolve() == receipt.source.root
        and capture_source_identity(receipt.source.root,receipt.source.file) == receipt.source.source_identity
        and (receipt.constructor_context is None or
             receipt.constructor_context.current(receipt.context,receipt.source.root)))

from .original_binary_input import seal_original_binary_primary as seal_original_binary_primary
((_binary_call_args:=(capture_primary_review_input,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','seal_original_binary_primary') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
