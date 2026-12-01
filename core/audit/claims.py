"""Pipeline-issued claim lineage, separate from checker evidence scope."""

from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING


MaterialAdmission = tuple[str, tuple[str, ...]]


def validate_material_admission(admission: object) -> None:
    """Validate immutable rejection context, never checker evidence."""
    if admission is not None and not (
        isinstance(admission, tuple) and len(admission) == 2
        and isinstance(admission[0], str) and isinstance(admission[1], tuple)
        and all(isinstance(value, str) for value in admission[1])
    ):
        raise TypeError("material admission must contain immutable declared material")


@dataclass(frozen=True, init=False)
class ClaimRevision:
    """One fixed statement in an explicitly linked claim history.

    IDs are issued by the pipeline, never read from model dictionaries.
    Occurrence records intake context only: it establishes neither source
    freshness nor binary image/representation identity. VerificationScope
    remains the producer's separate evidence binding.
    """

    claim_id: str
    revision_id: str
    revision: int
    parent_revision: str | None
    pass_id: str
    file: str
    function: str
    line_start: int
    _hypothesis: dict[str, Any] = field(repr=False)

    def __init__(self, hypothesis: dict[str, Any], *, pass_id: str,
                 file: str, function: str, line_start: int):
        if not isinstance(pass_id, str) or not pass_id.strip():
            raise ValueError("a claim requires a pipeline pass identity")
        object.__setattr__(self, "claim_id", uuid4().hex)
        object.__setattr__(self, "revision_id", uuid4().hex)
        object.__setattr__(self, "revision", 1)
        object.__setattr__(self, "parent_revision", None)
        object.__setattr__(self, "pass_id", pass_id)
        object.__setattr__(self, "file", file)
        object.__setattr__(self, "function", function)
        object.__setattr__(self, "line_start", line_start)
        object.__setattr__(self, "_hypothesis", deepcopy(dict(hypothesis)))
        # Only model-claim provenance; no checker evidence or source grant.
        _binary_call_args: tuple[object, ...]; _binary_call_kwargs: dict[str, object]
        if type(file) is str and file.startswith('binary:') and type(line_start) is int and line_start == 0:
            ((_binary_call_args:=(self,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_archive','record_original_binary_claim_revision') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id, map(type, dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    @property
    def hypothesis(self) -> dict[str, Any]:
        return deepcopy(self._hypothesis)

    def revise(self, hypothesis: dict[str, Any], *, pass_id: str) -> "ClaimRevision":
        """Explicitly link a new statement; no receipt or scope is copied."""
        child = ClaimRevision(hypothesis, pass_id=pass_id, file=self.file,
                              function=self.function, line_start=self.line_start)
        object.__setattr__(child, "claim_id", self.claim_id)
        object.__setattr__(child, "revision", self.revision + 1)
        object.__setattr__(child, "parent_revision", self.revision_id)
        return child

    def matches_occurrence(self, *, file: str, function: str, line_start: int, hypothesis: str) -> bool:
        """Check statement/location correspondence, without certifying source."""
        return (self.file, self.function, self.line_start, self._hypothesis.get("mechanism")) == (
            file, function, line_start or 0, hypothesis)

    def event_reference(self) -> dict[str, str]:
        """Compact producer link; scope stays on the checker observation."""
        return {"claim_id": self.claim_id, "revision_id": self.revision_id}

    def reference(self) -> dict:
        """Data-only reference; the containing observation owns its statement."""
        return {"claim_id": self.claim_id, "revision_id": self.revision_id, "revision": self.revision,
                "parent_revision": self.parent_revision, "pass_id": self.pass_id,
                "file": self.file, "function": self.function, "line_start": self.line_start}


def hypothesis_material_key(hypothesis: object, *, default_cwe: str = "") -> tuple[str, ...] | None:
    """Compare declared claim material, without inventing revision lineage.

    Confidence and primary selection are review opinions/ranking. Counter
    conditions and external assumptions must not disappear through a shared
    mechanism label. Malformed material is unavailable, never equivalent.
    """
    if not isinstance(hypothesis, dict) or not isinstance(default_cwe, str):
        return None
    mechanism = hypothesis.get("mechanism")
    if not isinstance(mechanism, str) or not mechanism.strip():
        return None
    values = []
    for key in ("cwe", "counter", "counter_scope", "guard_type", "assumed_property"):
        value = hypothesis.get(key, "")
        if value is None:
            value = ""
        if not isinstance(value, str):
            return None
        values.append(value.strip())
    values[0] = (values[0] or default_cwe.strip()).upper()
    values[2] = values[2].lower()
    values[3] = values[3].lower()
    return (mechanism.strip().casefold(), *values)
