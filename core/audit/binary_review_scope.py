"""Live binary-module stamps for review dispatch, never checker evidence.

A module stamp binds observed file bytes and their physical version. It does
not establish extraction correspondence, image base, ABI or build closure.
It is transient and must not be restored from model output or journal JSON.
"""
from __future__ import annotations

from core.audit.binary_endpoint_registry import SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType

from dataclasses import dataclass, field
from hashlib import sha256
import re
from pathlib import Path

from .knowledge_requests import KnowledgeOrigin


@dataclass(frozen=True)
class BinaryModuleSnapshot:
    path: Path
    resolved_path: Path
    sha256: str
    version: tuple[int, ...]

    def current(self) -> bool:
        # Growth already invalidates this physical version; reject it before
        # a content read, and bound races during that read to the original size.
        if (type(self.version) is not tuple or len(self.version) != 5
                or type(self.version[2]) is not int or self.version[2] < 0):
            return False
        return capture_binary_module(self.path, max_bytes=self.version[2]) == self


def capture_binary_module(path: Path | str, *, max_bytes: int | None = None) -> BinaryModuleSnapshot | None:
    """Capture a stable regular module using the existing full-content reader.

    A project container is not its selected binary. Until a selected module
    is available explicitly it remains unknown here. ``max_bytes`` bounds
    hashing before the raw importer copies a selected module. Before/after
    checks are best effort; they do not make a mutable module immutable.
    """
    from .binary_context import _binary_content_version, _target_content_sha

    try:
        candidate = Path(path).absolute()
        if candidate.suffix.lower() == ".gpr":
            return None
        resolved = candidate.resolve()
        before = _binary_content_version(candidate.stat())
        digest = (_target_content_sha(candidate) if max_bytes is None else
                  _target_content_sha(candidate, max_bytes=max_bytes))
        if (digest is None or candidate.resolve() != resolved
                or _binary_content_version(candidate.stat()) != before):
            return None
        return BinaryModuleSnapshot(candidate, resolved, digest, before)
    except (OSError, ValueError, TypeError, RuntimeError):
        return None


@dataclass(frozen=True)
class BinaryReviewPublicationScope:
    """One recorded binary occurrence and its original live module bytes.

    Address and size are recorded view metadata, not a decoded extent, FID,
    image-base proof or correspondence between instructions and decompilation.
    """
    module: BinaryModuleSnapshot
    file: str
    function: str
    address: int
    size: int
    context_digest: str | None = None
    # Transient pipeline view ownership, never reconstructed from journal data.
    view_context: dict | None = field(default=None, compare=False, repr=False)
    view_identity: BinaryInputIdentity | None = None

    def record(self) -> dict:
        value = {"version": 1, "domain": "binary_module", "file": self.file,
                 "function": self.function, "module_sha256": self.module.sha256,
                 "address": self.address, "size": self.size}
        return {**value, "context_digest": self.context_digest} if self.context_digest is not None else value

    def matches(self, outcome, gap: dict) -> bool:
        from .record import _as_int

        from .binary_context_inputs import binary_context_record_digest

        result = getattr(outcome, "review_result", None) or {}
        history = result.get("review_claims")
        has_context = isinstance(history, dict) and "binary_inputs" in history
        if has_context != (self.context_digest is not None):
            return False
        if has_context:
            from .review_claims import read_history

            retained = read_history(history)
            if (retained is None or not isinstance(self.context_digest, str)
                    or _SHA256.fullmatch(self.context_digest) is None
                    or binary_context_record_digest(retained.get("binary_inputs")) != self.context_digest):
                return False
        metadata = gap.get("metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        address = gap.get("address", metadata.get("address"))
        size = gap.get("size", metadata.get("size"))
        return ((outcome.file, outcome.function) == (self.file, self.function)
                and type(outcome.line) is int and outcome.line == 0
                and gap.get("file") == self.file
                and gap.get("name", gap.get("function")) == self.function
                and type(gap.get("line_start", 0)) is int and gap.get("line_start", 0) == 0
                and (gap.get("line_end") is None
                     or type(gap.get("line_end")) is int and gap.get("line_end") == 0)
                # Gap projections may omit address/size. The collector also
                # requires the checklist-derived full anchor to match this
                # scope, so an omitted projection never supplies an extent.
                and (address is None or _as_int(address) == self.address)
                and (size is None or _as_int(size) == self.size))

    def current(self, target_path) -> bool:
        try:
            if Path(target_path).absolute() != self.module.path or not self.module.current():
                return False
            if self.view_context is None and self.view_identity is None:
                # A contextual assessment cannot fall back to the legacy
                # module-only capability after a lossy transient-field copy.
                return self.context_digest is None
            ctx = self.view_context
            if not isinstance(ctx, dict) or self.view_identity is None:
                return False
            metadata = ctx.get("metadata")
            view_target = ctx.get("target_path")
            if not isinstance(view_target, (str, Path)):
                return False
            return (ctx.get("_binary_module_snapshot") is self.module
                    and Path(view_target).absolute() == self.module.path
                    and (ctx.get("file"), ctx.get("function"), ctx.get("address"))
                        == (self.file, self.function, self.address)
                    and type(ctx.get("address")) is int
                    and isinstance(metadata, dict) and type(metadata.get("size")) is int
                    and metadata["size"] == self.size
                    and capture_binary_input_identity(ctx, self) == self.view_identity)
        except (TypeError, ValueError, OSError, RuntimeError):
            return False

    def anchor(self) -> str:
        from .original_binary_callee_continuation import scope_anchor as scope_anchor
        _binary_call_args: tuple[object, ...]; _binary_call_kwargs: dict[str, object]
        measured=((_binary_call_args:=(self,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','scope_anchor') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id, map(type, dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if measured is not None:return measured
        plain = self.module_anchor()
        return (f"bin:ctx1:{self.context_digest}:{plain[4:]}"
                if self.context_digest is not None else binary_view_anchor(self.view_identity) or plain)
    def module_anchor(self) -> str:
        from .record import binary_item_hash

        value = binary_item_hash({"sha256": self.module.sha256},
                                 {"address": self.address, "size": self.size})
        assert value is not None
        return value


def capture_binary_publication_scope(ctx: dict, module: BinaryModuleSnapshot) -> BinaryReviewPublicationScope | None:
    from core.inventory.binary_builder import BINARY_PATH_PREFIX

    file, function = ctx.get("file"), ctx.get("function")
    address = ctx.get("address")
    metadata = ctx.get("metadata")
    size = metadata.get("size") if isinstance(metadata, dict) else None
    if (not isinstance(file, str) or not file.startswith(BINARY_PATH_PREFIX)
            or not isinstance(function, str) or not function
            or type(address) is not int or address < 0 or type(size) is not int or size <= 0):
        return None
    scope = BinaryReviewPublicationScope(module, file, function, address, size)
    identity = capture_binary_input_identity(ctx, scope)
    return (BinaryReviewPublicationScope(module, file, function, address, size,
                view_context=ctx, view_identity=identity) if identity is not None else scope)


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class BinaryInputIdentity:
    """Original module and available view inputs, not extraction evidence.

    The physical version is an in-run observation. The view digest covers
    supplied raw text, not its postfit delivery or machine-code fidelity.
    A known analysis digest conservatively versions the full parsed database;
    it does not authenticate recovered facts. A threat-model digest versions
    pre-fit rendered material without proving delivery, granting authority or
    proving empty output means
    absence. Other external inputs remain separate dependencies.
    """
    module_sha256: str
    module_version: tuple[int, ...]
    address: int
    size: int
    representation: str
    view_sha256: str
    analysis_sha256: str | None = None
    threat_model_sha256: str | None = None
    integer_abi_sha256: str | None = None
    domain: str = field(default="binary_view", init=False)

    def __post_init__(self):
        if (not isinstance(self.module_sha256, str) or _SHA256.fullmatch(self.module_sha256) is None
                or not isinstance(self.view_sha256, str) or _SHA256.fullmatch(self.view_sha256) is None
                or not isinstance(self.module_version, tuple) or len(self.module_version) != 5
                or any(type(value) is not int for value in self.module_version)
                or type(self.address) is not int or self.address < 0
                or type(self.size) is not int or self.size <= 0
                or self.representation not in ("decompilation", "disassembly")
                or (self.analysis_sha256 is not None and
                    (not isinstance(self.analysis_sha256, str) or _SHA256.fullmatch(self.analysis_sha256) is None))
                or (self.threat_model_sha256 is not None and
                    (not isinstance(self.threat_model_sha256, str) or _SHA256.fullmatch(self.threat_model_sha256) is None))
                or (self.integer_abi_sha256 is not None and
                    (not isinstance(self.integer_abi_sha256, str) or _SHA256.fullmatch(self.integer_abi_sha256) is None))):
            raise ValueError("binary identity requires complete original input stamps")


def binary_view_anchor(identity: BinaryInputIdentity | None) -> str | None:
    """Persist view text identity, without turning its physical epoch into proof."""
    if not isinstance(identity, BinaryInputIdentity):
        return None
    if (identity.analysis_sha256 is not None and identity.threat_model_sha256 is not None
            and identity.integer_abi_sha256 is not None):
        prefix = (f"bin:inputs3:{identity.analysis_sha256}:{identity.threat_model_sha256}:"
                  f"{identity.integer_abi_sha256}")
    elif identity.analysis_sha256 is not None and identity.threat_model_sha256 is not None:
        prefix = f"bin:inputs2:{identity.analysis_sha256}:{identity.threat_model_sha256}"
    else:
        prefix = (f"bin:inputs1:{identity.analysis_sha256}" if identity.analysis_sha256 is not None
                  else "bin:view1")
    return (f"{prefix}:{identity.representation}:{identity.view_sha256}:"
            f"{identity.module_sha256}:{identity.address:x}:{identity.size:x}")


@dataclass(frozen=True, kw_only=True)
class BinaryKnowledgeOrigin(KnowledgeOrigin):
    """Binary input occurrence; source-line identities remain inapplicable."""
    binary_identity: BinaryInputIdentity

    def __post_init__(self):
        from core.inventory.binary_builder import BINARY_PATH_PREFIX

        if (not isinstance(self.binary_identity, BinaryInputIdentity)
                or self.source_identity is not None
                or type(self.line_start) is not int or self.line_start != 0
                or type(self.line_end) is not int or self.line_end != 0
                or not isinstance(self.pass_id, str) or not self.pass_id
                or not isinstance(self.file, str) or not self.file.startswith(BINARY_PATH_PREFIX)
                or not isinstance(self.function, str) or not self.function):
            raise ValueError("binary origin cannot substitute for a source identity")


def capture_binary_input_identity(ctx: dict, scope: BinaryReviewPublicationScope) -> BinaryInputIdentity | None:
    """Capture input data from a current original scope, never model stamps."""
    source, representation = ctx.get("source"), ctx.get("representation")
    if (not isinstance(source, str) or not source.strip()
            or not isinstance(representation, str) or representation not in ("decompilation", "disassembly")
            or not scope.module.current()):
        return None
    analysis = ctx.get("_binary_analysis_projection_sha256")
    # Unknown projections retain legacy live view-only review capability, but
    # their view1 anchors never earn current automatic cache credit. Losing a
    # previously known digest still changes the immutable identity and refuses
    # the original scope; this is not a known-to-unknown downgrade.
    if analysis is not None:
        from .binary_context import _MAX_REDB_BYTES
        from .redb_read_scope import database_projection_digest
        database = ctx.get("_binary_analysis_database")
        if (not isinstance(analysis, str) or _SHA256.fullmatch(analysis) is None
                or database is None or database_projection_digest(database, _MAX_REDB_BYTES) != analysis):
            return None
    threat = ctx.get("_binary_threat_model_sha256")
    if threat is not None:
        from .binary_context import _load_threat_model
        from .binary_threat_inputs import binary_threat_material_digest
        if (not isinstance(threat, str) or _SHA256.fullmatch(threat) is None
                or binary_threat_material_digest(ctx.get("threat_model")) != threat
                or binary_threat_material_digest(_load_threat_model(scope.module.path)) != threat):
            return None
    from .binary_integer_inputs import BinaryIntegerContext
    abi_owner = ctx.get("_binary_integer_abi_owner")
    abi_digest = None
    if abi_owner is not None or "integer_abi_context" in ctx:
        if (not isinstance(abi_owner, BinaryIntegerContext) or abi_owner.target_path != scope.module.path
                or not abi_owner.current(ctx.get("integer_abi_context"))):
            return None
        abi_digest = abi_owner.digest
    try:
        return BinaryInputIdentity(scope.module.sha256, scope.module.version,
            scope.address, scope.size, representation, sha256(source.encode("utf-8")).hexdigest(),
            analysis_sha256=analysis, threat_model_sha256=threat, integer_abi_sha256=abi_digest)
    except (UnicodeEncodeError, ValueError):
        return None


def origin_input_identity(origin: KnowledgeOrigin):
    """Retain the domain; a binary input is never a SourceIdentity."""
    return origin.binary_identity if isinstance(origin, BinaryKnowledgeOrigin) else origin.source_identity


def same_review_snapshot(left: KnowledgeOrigin, right: KnowledgeOrigin) -> bool:
    if not isinstance(left, KnowledgeOrigin) or not isinstance(right, KnowledgeOrigin):
        return False
    if isinstance(left, BinaryKnowledgeOrigin) != isinstance(right, BinaryKnowledgeOrigin):
        return False
    return ((left.file, left.function, left.line_start, left.line_end, origin_input_identity(left))
            == (right.file, right.function, right.line_start, right.line_end, origin_input_identity(right)))


from .binary_endpoint_registry import seal_endpoints as _seal_binary_endpoint_catalog
_ORIGINAL_BINARY_ENDPOINT_BINDINGS=_seal_binary_endpoint_catalog(('binary_view_anchor', 'capture_binary_input_identity', 'capture_binary_publication_scope'))
