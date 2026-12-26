"""Scoped admission of high-level client calls owned by a review unit.

These observations include response-cache replays and identified retry attempts
from compatible clients. Opaque provider-internal retries remain unobserved.
The underlying budget client remains the spend authority.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from threading import Event, RLock
from weakref import ref, ReferenceType
from typing import TypeVar, cast
from types import FunctionType
from uuid import uuid4

from core.llm.budget_errors import LLMCallAdmissionRefused, LLMBudgetExceededError

Admission = Callable[[str, str], bool]
T = TypeVar("T")


class KnowledgeCallRefused(LLMCallAdmissionRefused):
    """A unit admission refusal, rather than a global budget failure."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"Owned client dispatch refused ({reason})")


# Original owned_call_scope factory pin. The active Scope's mutable field is
# descriptive; it cannot redefine the preparation callback after issuance.
_SCOPE_PREPARATIONS = {}  # type: dict[int, tuple[ReferenceType[_Scope], Callable[[], bool] | None]]
_SCOPE_PREPARATIONS_LOCK = RLock()


def _bind_original_preparation(scope):
    key=id(scope)
    def retired(original):
        with _SCOPE_PREPARATIONS_LOCK:
            value=_SCOPE_PREPARATIONS.get(key)
            if value is not None and value[0] is original:
                _SCOPE_PREPARATIONS.pop(key,None)
    with _SCOPE_PREPARATIONS_LOCK:
        if key in _SCOPE_PREPARATIONS:
            raise KnowledgeCallRefused("scope_preparation_reissued")
        _SCOPE_PREPARATIONS[key]=(ref(scope,retired),scope.preparation_validity)


def _original_preparation(scope):
    with _SCOPE_PREPARATIONS_LOCK:
        value=_SCOPE_PREPARATIONS.get(id(scope))
        if (value is None or value[0]() is not scope
                or scope.preparation_validity is not value[1]):
            raise KnowledgeCallRefused("scope_preparation_identity_changed")
        return value[1]


def _retire_original_preparation(scope):
    with _SCOPE_PREPARATIONS_LOCK:
        value=_SCOPE_PREPARATIONS.get(id(scope))
        if value is not None and value[0]() is scope:
            _SCOPE_PREPARATIONS.pop(id(scope),None)


def _call_original_dark_scope(scope,name,arguments):
    """Only original issued Dark scopes select the new callback path."""
    from . import ordinary_primary_publication as g
    records=g._DARK_SCOPE_RECORDS_ORIGINAL
    marker=g._DARK_ACTIVE_SCOPE_ORIGINAL
    if (g._DARK_ACTIVE_SCOPE is not marker or type(marker) is not ContextVar
            or g._DARK_SCOPE_RECORDS is not records or type(records) is not dict
            or any(type(key) is not int for key in dict.keys(records))):
        raise KnowledgeCallRefused('original_dark_scope_registry_changed')
    classification=ContextVar.get(marker,None)
    if classification is not None and (type(classification) is not tuple or len(classification)!=2):
        raise KnowledgeCallRefused('original_dark_scope_classification_changed')
    row=dict.get(records,id(scope))
    if row is None:
        # Original thread-local classification grants NO callback/fee authority;
        # it prevents erased native custody from falling into generic callbacks.
        if classification is not None and classification[1] is scope:
            raise KnowledgeCallRefused('original_dark_scope_custody_missing')
        return False,None
    if (type(row) is not tuple or len(row)!=3 or type(row[0]) is not ReferenceType
            or row[0]() is not scope):
        raise KnowledgeCallRefused('original_dark_scope_not_issued')
    binding=g._DARK_LOOKUP_BINDING
    if (binding is not g._DARK_ORIGINAL_BINDING
            or not g._original_scalar_function_binding_current(binding,None)):
        raise KnowledgeCallRefused('original_dark_lookup_changed')
    try:
        endpoint=binding[2]('invoke_original_dark_scope_callback')
        if (type(endpoint) is not tuple or len(endpoint)!=6 or type(endpoint[0]) is not dict
                or not frozenset(map(id,map(type,dict.keys(endpoint[0])))).issubset((id(str),))
                or type(endpoint[1]) is not str or endpoint[1]!='invoke_original_dark_scope_callback'
                or type(endpoint[2]) is not FunctionType
                or dict.get(endpoint[0],endpoint[1]) is not endpoint[2]
                or endpoint[2].__code__ is not endpoint[3] or endpoint[2].__globals__ is not endpoint[0]
                or endpoint[2].__defaults__ is not endpoint[4] or endpoint[4] is not None
                or endpoint[2].__kwdefaults__ is not endpoint[5] or endpoint[5] is not None):
            raise KnowledgeCallRefused('original_dark_callback_endpoint_changed')
        answer=endpoint[2](scope,name,arguments)
    except ValueError as error:
        raise KnowledgeCallRefused('original_dark_scope_custody_changed') from error
    return True,answer


_DARK_SCOPE_CALL_BINDING=(_call_original_dark_scope,_call_original_dark_scope.__code__,
    _call_original_dark_scope.__globals__,None,None)
_DARK_SCOPE_CALL_ORIGINAL=_DARK_SCOPE_CALL_BINDING


@dataclass
class _Scope:
    admit: Admission
    closed: Event
    work_id: str | None = None
    beneficiaries: tuple[str, ...] = ()
    validity: Callable[[], bool] | None = None
    on_unobserved_attempts: Callable[[], None] | None = None
    # Data occurrence only: original factory entropy, never a native owner,
    # paid attempt, allowance, or serializable admission capability.
    _invocation_id: str = field(default_factory=lambda: uuid4().hex, init=False, repr=False, compare=False)
    attempt_observer_factory: Callable[[object, object], object] | None = field(default=None, repr=False, compare=False)
    # Original PRE-only physical preflight; NEVER forwarded as locked SDK validity.
    preparation_validity: Callable[[], bool] | None = field(default=None, repr=False, compare=False)

    @property
    def invocation_id(self) -> str:
        return self._invocation_id

    def validate(self) -> bool:
        """Check captured lifetime without consuming another admission credit."""
        if self.closed.is_set():
            raise KnowledgeCallRefused("scope_closed")
        _original_preparation(self)  # Pure original identity, not callback execution.
        binding=_DARK_SCOPE_CALL_BINDING
        if (binding is not _DARK_SCOPE_CALL_ORIGINAL or type(binding) is not tuple or len(binding)!=5
                or type(binding[0]) is not FunctionType or binding[0] is not _call_original_dark_scope
                or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
                or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None):
            raise KnowledgeCallRefused('original_dark_framework_callback_changed')
        dark_selected,dark_answer=binding[0](self,'validity',())
        if dark_selected:
            if dark_answer is not True:raise KnowledgeCallRefused("unit_validity")
        elif self.validity is not None and self.validity() is not True:
            raise KnowledgeCallRefused("unit_validity")
        _original_preparation(self)
        return True

    def preparation_current(self) -> bool:
        # Observer/SDK pure check; no callback, source read, journal or grant.
        if self.closed.is_set():
            return False
        try:
            _original_preparation(self)
        except KnowledgeCallRefused:
            return False
        return True


    def validate_preparation(self) -> bool:
        """Original unlocked PRE source check, followed by pure lifetime check."""
        self.validate()
        original=_original_preparation(self)
        binding=_DARK_SCOPE_CALL_BINDING
        if (binding is not _DARK_SCOPE_CALL_ORIGINAL or type(binding) is not tuple or len(binding)!=5
                or type(binding[0]) is not FunctionType or binding[0] is not _call_original_dark_scope
                or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
                or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None):
            raise KnowledgeCallRefused('original_dark_framework_callback_changed')
        dark_selected,dark_answer=binding[0](self,'preparation_validity',())
        if dark_selected:
            if dark_answer is not True:raise KnowledgeCallRefused("unit_preparation_validity")
        elif original is not None and original() is not True:
            raise KnowledgeCallRefused("unit_preparation_validity")
        # Do not reread and adopt a callback that replaced itself during PRE.
        _original_preparation(self)
        return self.validate()


_current: ContextVar[_Scope | None] = ContextVar("audit_knowledge_call_scope", default=None)


@contextmanager
def owned_call_scope(admit: Admission, *, work_id: str | None = None,
                     beneficiaries: tuple[str, ...] = (),
                     validity: Callable[[], bool] | None = None,
                     on_unobserved_attempts: Callable[[], None] | None = None,
                     attempt_observer_factory: Callable[[object, object], object] | None = None,
                     preparation_validity: Callable[[], bool] | None = None) -> Iterator[None]:
    if validity is not None and not callable(validity):
        raise TypeError("owned call validity must be callable")
    if on_unobserved_attempts is not None and not callable(on_unobserved_attempts):
        raise TypeError("unobserved attempt notification must be callable")
    if attempt_observer_factory is not None and not callable(attempt_observer_factory):
        raise TypeError("attempt observer factory must be callable")
    if preparation_validity is not None and not callable(preparation_validity):
        raise TypeError("owned PRE validity must be callable")
    scope = _Scope(admit, Event(), work_id, tuple(beneficiaries), validity, on_unobserved_attempts,
                   attempt_observer_factory=attempt_observer_factory,
                   preparation_validity=preparation_validity)
    _bind_original_preparation(scope)
    token = None
    try:
        token = _current.set(scope)
        yield
    finally:
        try:
            scope.closed.set()
        finally:
            try:
                if token is not None:
                    _current.reset(token)
            finally:
                _retire_original_preparation(scope)


def _accounting_context_kwargs(client: object, *, work_id: str | None,
                              beneficiaries: tuple[str, ...]) -> dict:
    """Forward pipeline provenance only to an explicit accounting protocol."""
    try:
        version = getattr(client, "_attempt_accounting_protocol", None)
    except Exception:
        return {}
    if type(version) is not int or version != 1 or not work_id:
        return {}
    return {"accounting_work_id": work_id,
            "accounting_beneficiaries": tuple(dict.fromkeys(beneficiaries))}


class _ObservedClient:
    def __init__(self, client: object, scope: _Scope, purpose: str):
        self.__wrapped__ = client
        self._scope = scope
        self._purpose = purpose

    def __getattr__(self, name: str):
        return getattr(self.__wrapped__, name)

    def _invoke(self, method: str, args: tuple, kwargs: dict):
        self._scope.validate()
        # Fixed private issuer contexts, never a family label or Scope marker.
        # The integrated source epoch includes BOTH original producer modules.
        from .original_glance_members import (
            _ACTIVE_BATCH, _FULL_INVOCATION, original_member_native_delegate,
        )
        from .original_flow_members import _ACTIVE_FLOW, original_flow_native_delegate
        from .knowledge_study import _FULL_SOURCE_CALL
        flow = _ACTIVE_FLOW.get()
        if flow is not None and (
            _ACTIVE_BATCH.get() is not None
            or _FULL_INVOCATION.get() is not None
            or _FULL_SOURCE_CALL.get() is not None
        ):
            raise KnowledgeCallRefused("simultaneous_original_native_families")
        native_delegate = (original_flow_native_delegate(self.__wrapped__, self._scope, method)
                           if flow is not None else
                           original_member_native_delegate(self.__wrapped__, self._scope, method))
        if native_delegate is None:
            from .ordinary_primary_native import original_ordinary_primary_delegate
            native_delegate = original_ordinary_primary_delegate(self.__wrapped__, self._scope, method)
        binding=_DARK_SCOPE_CALL_BINDING
        if (binding is not _DARK_SCOPE_CALL_ORIGINAL or type(binding) is not tuple or len(binding)!=5
                or type(binding[0]) is not FunctionType or binding[0] is not _call_original_dark_scope
                or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
                or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None):
            raise KnowledgeCallRefused('original_dark_framework_callback_changed')
        dark_selected,dark_answer=binding[0](self._scope,'attempt_observer_factory',(self.__wrapped__,self._scope))
        observer=(dark_answer if dark_selected else
            self._scope.attempt_observer_factory(self.__wrapped__,self._scope)
            if self._scope.attempt_observer_factory is not None else None)
        if observer is not None:
            preparation_protocol=getattr(self.__wrapped__,"_attempt_preparation_protocol",None)
            if type(preparation_protocol) is not int or preparation_protocol!=1:
                raise KnowledgeCallRefused("original_pre_admission_protocol_unavailable")
        if observer is None:
            binding=_DARK_SCOPE_CALL_BINDING
            if (binding is not _DARK_SCOPE_CALL_ORIGINAL or type(binding) is not tuple or len(binding)!=5
                    or type(binding[0]) is not FunctionType or binding[0] is not _call_original_dark_scope
                    or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
                    or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None):
                raise KnowledgeCallRefused('original_dark_framework_callback_changed')
            dark_selected,dark_answer=binding[0](self._scope,'admit',(self._purpose,method))
            if not (dark_answer if dark_selected else self._scope.admit(self._purpose,method)):
                raise KnowledgeCallRefused("unit_admission")
        else:
            try:
                with observer.capture_admission(initial=True):  # type: ignore[union-attr]  # Original opaque observer protocol; no live interface coercion.
                    binding=_DARK_SCOPE_CALL_BINDING
                    if (binding is not _DARK_SCOPE_CALL_ORIGINAL or type(binding) is not tuple or len(binding)!=5
                            or type(binding[0]) is not FunctionType or binding[0] is not _call_original_dark_scope
                            or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
                            or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None):
                        raise KnowledgeCallRefused('original_dark_framework_callback_changed')
                    dark_selected,dark_answer=binding[0](self._scope,'admit',(self._purpose,method))
                    if not (dark_answer if dark_selected else self._scope.admit(self._purpose,method)):
                        raise KnowledgeCallRefused("unit_admission")
            except (LLMBudgetExceededError,LLMCallAdmissionRefused):
                raise
            except Exception as error:
                raise KnowledgeCallRefused("checkpoint_original_admission_unavailable") from error
        owned = _accounting_context_kwargs(
            self.__wrapped__, work_id=self._scope.work_id,
            beneficiaries=self._scope.beneficiaries,
        )
        try:
            protocol = getattr(self.__wrapped__, "_attempt_admission_protocol", None)
        except Exception:
            protocol = None
        if type(protocol) is int and protocol == 1:
            first = True
            def admit_attempt():
                nonlocal first
                self._scope.validate()
                if observer is not None:
                    if observer.consume_prepared_attempt() is not True:
                        raise KnowledgeCallRefused("unit_admission")
                    first=False
                elif first:
                    # Original no-hook behavior stays unchanged.
                    first=False
                else:
                    binding=_DARK_SCOPE_CALL_BINDING
                    if (binding is not _DARK_SCOPE_CALL_ORIGINAL or type(binding) is not tuple or len(binding)!=5
                            or type(binding[0]) is not FunctionType or binding[0] is not _call_original_dark_scope
                            or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
                            or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None):
                        raise KnowledgeCallRefused('original_dark_framework_callback_changed')
                    dark_selected,dark_answer=binding[0](self._scope,'admit',(self._purpose,method))
                    if not (dark_answer if dark_selected else self._scope.admit(self._purpose,method)):
                        raise KnowledgeCallRefused("unit_admission")
                return True
            owned["accounting_attempt_admission"] = admit_attempt
        elif self._scope.on_unobserved_attempts is not None:
            binding=_DARK_SCOPE_CALL_BINDING
            if (binding is not _DARK_SCOPE_CALL_ORIGINAL or type(binding) is not tuple or len(binding)!=5
                    or type(binding[0]) is not FunctionType or binding[0] is not _call_original_dark_scope
                    or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
                    or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None):
                raise KnowledgeCallRefused('original_dark_framework_callback_changed')
            dark_selected,dark_answer=binding[0](self._scope,'on_unobserved_attempts',())
            if not dark_selected:self._scope.on_unobserved_attempts()
        try:
            validity_protocol = getattr(self.__wrapped__, "_attempt_validity_protocol", None)
        except Exception:
            validity_protocol = None
        if type(validity_protocol) is int and validity_protocol == 1:
            owned["accounting_attempt_validity"] = self._scope.validate
        if observer is not None:
            def prepare_attempt(client,identity):
                # Actual SDK PRE phase precedes PreparedAttempt's owner lock.
                # First receipt remains one-use; no second initial admission.
                self._scope.validate_preparation()
                def original_retry_admission():
                    binding=_DARK_SCOPE_CALL_BINDING
                    if (binding is not _DARK_SCOPE_CALL_ORIGINAL or type(binding) is not tuple or len(binding)!=5
                            or type(binding[0]) is not FunctionType or binding[0] is not _call_original_dark_scope
                            or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
                            or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None):
                        raise KnowledgeCallRefused('original_dark_framework_callback_changed')
                    dark_selected,dark_answer=binding[0](self._scope,'admit',(self._purpose,method))
                    return dark_answer if dark_selected else self._scope.admit(self._purpose,method)
                observer.prepare_actual_attempt(client,identity,first,original_retry_admission)
                self._scope.validate_preparation()
            owned["accounting_attempt_preparation"]=prepare_attempt
            owned["accounting_attempt_observer"]=observer
        if native_delegate is None:
            return getattr(self.__wrapped__, method)(*args, **{**kwargs, **owned})
        # Retain the exact original bound delegate; no dynamic public wrapper
        # may substitute a response after a genuine SDK call.
        return native_delegate(*args,**{**kwargs,**owned})

    def generate(self, *args, **kwargs):
        return self._invoke("generate", args, kwargs)

    def generate_structured(self, *args, **kwargs):
        return self._invoke("generate_structured", args, kwargs)


def _prepare_observed_dispatch() -> None:
    """Initialize original dispatch definitions before a scoped view is handed off.

    This imports the same definition-bound dependencies used by _invoke and
    Scope validation. It selects no family, invokes no callback and grants no
    admission; the original checks still run on the calling worker.
    """
    from importlib import import_module

    for name in (
        ".ordinary_primary_publication", ".original_glance_members",
        ".original_flow_members", ".knowledge_study", ".ordinary_primary_native",
    ):
        import_module(name, __package__)


def observed_client(client: T, *, purpose: str = "auxiliary") -> T:
    """Prepare a scoped admission view for handoff without mutating the client."""
    scope = _current.get()
    if client is None or scope is None:
        return client
    if isinstance(client, _ObservedClient):
        if client._scope is scope and client._purpose == purpose:
            return client
        client = cast(T, client.__wrapped__)
    _prepare_observed_dispatch()
    return cast(T, _ObservedClient(client, scope, purpose))
