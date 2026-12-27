"""Original raw-import/cache observation; no native completion authority.

The result is DATA until the separate native binary input variant consumes its
original producer lifetime. Existing projects and databases are not inputs.
"""
from __future__ import annotations
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from core.audit.binary_endpoint_registry import SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING

from contextlib import contextmanager
from hashlib import sha256
import os
from core.llm.budget_errors import LLMBudgetExceededError as _NativeOperationBudgetExceeded
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING is True:
    _binary_call_kwargs = {}  # type: dict[str, object]

from types import FunctionType
from core.atomic_fs import open_exclusive_artifact
from core.run.scratch import scratch_dir
from core.source import open_regular
from .headless import create_project_from_binary, export_project
from . import headless as _headless
import core.sandbox as _sandbox
from core.sandbox import context as _sandbox_context
import core.audit.binary_context as _binary_context
import core.audit.binary_review_scope as _binary_scope
import core.json as _json
_BACKEND = _sandbox_context.run
if _sandbox.run is not _BACKEND or _BACKEND.__globals__ is not vars(_sandbox_context):
    raise ValueError("original binary extraction backend unavailable")
# Retain the original definitions before any backend operation. Consumers must
# independently authenticate this module before treating its invocation as an
# issuer; these observations deliberately grant no A-F/G authority.
_CREATE = create_project_from_binary
_EXPORT = export_project
_DEFINITIONS = tuple((fn, fn.__code__, fn.__globals__) for fn in (
    _CREATE, _EXPORT, _headless._selected_headless, _BACKEND, _binary_context.load_redb_binding,
    _binary_scope.capture_binary_module, _json.save_json))
_BINDINGS = ((vars(_headless),'create_project_from_binary',_CREATE),
    (vars(_headless),'export_project',_EXPORT),
    (vars(_headless),'_selected_headless',_headless._selected_headless),
    (vars(_sandbox),'run',_BACKEND),
    (vars(_sandbox_context),'run',_BACKEND),
    (vars(_binary_context),'load_redb_binding',_binary_context.load_redb_binding),
    (vars(_binary_scope),'capture_binary_module',_binary_scope.capture_binary_module),
    (vars(_json),'save_json',_json.save_json))
_COPY_LIMIT = 512 * 1024 * 1024
def _definitions_current():
    return (create_project_from_binary is _CREATE and export_project is _EXPORT
            and all(type(namespace) is dict and dict.get(namespace,name) is original
                    for namespace,name,original in _BINDINGS)
            and all(type(fn) is FunctionType and fn.__code__ is code
                    and fn.__globals__ is namespace
                    for fn, code, namespace in _DEFINITIONS))


def _version(info):
    return (info.st_dev, info.st_ino, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def original_raw_binary_cache(binary_path, output_dir, *, backend_path, timeout=300):
    """Own a fresh original raw import, full export and capped cache read.

    Yields the original module snapshot and actual original cache read scope.
    These remain DATA, not publicly constructible native input credentials.
    The operation's private scratch lifetime encloses the consumer callback.
    A native consumer must revalidate the module/read and its own owner after
    that callback, including its post-WAL boundary.
    """
    from core.audit.binary_context import load_redb_binding
    from core.audit.binary_review_scope import capture_binary_module
    from core.audit.redb_read_scope import database_projection_digest, _primitive_snapshot
    from core.json import save_json
    from .model import REDatabase

    if type(timeout) is not int or not 1 <= timeout <= 3600:
        raise ValueError("binary extraction timeout outside 1..3600 seconds")
    if not _definitions_current():
        raise ValueError("original binary producer definition unavailable")
    backend = capture_binary_module(_headless._selected_headless(backend_path),
                                    max_bytes=_COPY_LIMIT)
    if backend is None:
        raise ValueError("selected binary extraction backend unavailable")
    module = capture_binary_module(binary_path, max_bytes=_COPY_LIMIT)
    if module is None or module.version[2] > _COPY_LIMIT:
        raise ValueError("stable bounded binary module unavailable")
    class _CopyStreamLifetime:
        def __init__(self, resource):
            self.resource = resource

        def __enter__(self):
            return type(self.resource).__enter__(self.resource)

        def __exit__(self, error_type, primary, traceback):
            cleanup = None
            try:
                type(self.resource).__exit__(self.resource, error_type, primary, traceback)
            except BaseException as error:
                cleanup = error
            protected = lambda error: (error is not None and
                                      (not isinstance(error, Exception) or
                                       isinstance(error, _NativeOperationBudgetExceeded)))
            selected = (primary if protected(primary) else cleanup if protected(cleanup)
                        else primary if primary is not None else cleanup)
            if selected is primary:
                return False
            if selected is not None:
                trace = BaseException.__traceback__.__get__(selected, BaseException)
                if primary is not None:
                    raise BaseException.with_traceback(selected, trace) from primary
                raise BaseException.with_traceback(selected, trace)
            return False

    class _OwnedTargetDescriptor:
        def __init__(self, path):
            self.path = path
            self.fd = None

        def __enter__(self):
            self.fd = open_exclusive_artifact(self.path)
            return self.fd

        def __exit__(self, error_type, error, traceback):
            os.close(self.fd)
            return False

    class _SourceStreamLifetime(_CopyStreamLifetime):
        def __init__(self, path):
            self.path = path
            self.resource = None

        def __enter__(self):
            self.resource = open_regular(self.path, "rb")
            if self.resource is None:
                raise ValueError("binary module unavailable before copy")
            try:
                return super().__enter__()
            except BaseException as error:
                trace = BaseException.__traceback__.__get__(error, BaseException)
                self.__exit__(type(error), error, trace)
                raise

    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    with scratch_dir("raptor-native-binary-", dir=destination,
                     keepalive=True) as work:
        # The original importer opens this private copy, never a later path
        # lookup of the mutable caller target. Keep its basename: backend
        # language/format detection may depend on the original extension.
        work = Path(work)
        raw_dir = work / "raw"
        raw_dir.mkdir()
        raw = raw_dir / module.path.name
        with _SourceStreamLifetime(module.path) as stream:
            digest = sha256()
            copied = 0
            if _version(os.fstat(stream.fileno())) != module.version:
                raise ValueError("binary module changed before copy")
            with _CopyStreamLifetime(_OwnedTargetDescriptor(raw)) as target_fd:
                with _CopyStreamLifetime(os.fdopen(target_fd, "wb", closefd=False)) as target:
                    while True:
                        chunk = stream.read(min(1024 * 1024, _COPY_LIMIT - copied + 1))
                        if not chunk:
                            break
                        copied += len(chunk)
                        if copied > _COPY_LIMIT:
                            raise ValueError("binary copy exceeds observation ceiling")
                        digest.update(chunk)
                        target.write(chunk)
            if _version(os.fstat(stream.fileno())) != module.version:
                raise ValueError("binary module changed during copy")
        if digest.hexdigest() != module.sha256 or not module.current():
            raise ValueError("binary copy does not match original module")
        copy_module = capture_binary_module(raw, max_bytes=_COPY_LIMIT)
        if copy_module is None or copy_module.sha256 != module.sha256:
            raise ValueError("private binary copy changed before import")
        if not _definitions_current() or not backend.current():
            raise ValueError("binary producer changed before import")
        project = _CREATE(raw, work / "project", timeout=timeout,backend_path=backend.path)
        # Import is a long-running external operation. Never start a second
        # extraction stage using an input or backend that changed meanwhile.
        if (not module.current() or not copy_module.current()
                or not backend.current() or not _definitions_current()):
            raise ValueError("binary producer or module changed before export")
        exported = _EXPORT(project, work / "export.json",
                           decompile=True, timeout=timeout,backend_path=backend.path)
        if (not _definitions_current() or not module.current()
                or not copy_module.current() or not backend.current()):
            raise ValueError("binary producer or module changed during extraction")
        original_read = load_redb_binding(exported)
        if not original_read.current():
            raise ValueError("original binary export changed during read")
        # Serialize the exact observed primitive projection, rather than
        # invoking the bridge's project-metadata hash-stamping path.
        document = _primitive_snapshot(original_read.database.to_dict())
        projection = original_read.projection_sha256
        if (projection is None or database_projection_digest(
                original_read.database, original_read.max_bytes) != projection):
            raise ValueError("binary export projection unavailable")
        # The only export-to-cache transform is this measured-copy stamp.
        # Its authority is DATA: generic cache readers may compare it with
        # target bytes, but it cannot enroll a native input or producer.
        metadata = document.setdefault("metadata", {})
        if type(metadata) is not dict:
            raise ValueError("binary export metadata is not a literal mapping")
        metadata["binary_sha256"] = module.sha256
        expected = database_projection_digest(
            REDatabase.from_dict(document), original_read.max_bytes)
        if expected is None:
            raise ValueError("normalized binary cache projection unavailable")
        cache = destination / "re-database.json"
        save_json(cache, document, stream=True)
        read = load_redb_binding(cache)
        if (read.projection_sha256 != expected or not read.current()
                or not original_read.current() or not module.current()
                or not _definitions_current() or not copy_module.current() or not backend.current()):
            raise ValueError("binary cache readback differs from original export")
        # This API intentionally returns DATA. A separate original input
        # issuer must capture the entire producer/view/formatter lifecycle;
        # neither this tuple nor a copied read scope is a native credential.
        from core.audit.original_binary_input import original_binary_pipeline as original_binary_pipeline
        _binary_call_args = (module, copy_module, original_read, read, backend)
        _binary_call_kwargs = {}
        _binary_accessor = _BINARY_ACCESSOR_BINDING
        # Validate the captured registry accessor before asking it for an endpoint.
        # Accessor fields: function/code/globals/defaults (0..4), owning module/name
        # (5/6), sys namespace/modules (7/8), closure/captured cell identities (9/10).
        # Compare key types by identity, avoiding user-defined equality methods.
        if not (
            type(_binary_accessor) is tuple
            and len(_binary_accessor) == 11
            and (type(_binary_accessor[0]) is _BinaryFunctionType)
            and (type(_binary_accessor[2]) is dict)
            and frozenset(map(id, map(type, dict.keys(_binary_accessor[2])))).issubset((id(str),))
            and (type(_binary_accessor[5]) is _BinaryModuleType)
            and (_BinaryModuleType.__getattribute__(_binary_accessor[5], "__dict__") is _binary_accessor[2])
            and (type(_binary_accessor[7]) is dict)
            and frozenset(map(id, map(type, dict.keys(_binary_accessor[7])))).issubset((id(str),))
            and (dict.get(_binary_accessor[7], "modules") is _binary_accessor[8])
            and (type(_binary_accessor[8]) is dict)
            and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_accessor[8]))))).issubset(
                (id(str),)
            )
            and (dict.get(_binary_accessor[8], _binary_accessor[6]) is _binary_accessor[5])
            # Check the captured closure, then the accessor definition itself.
            and (_binary_accessor[0].__closure__ is _binary_accessor[9])
            and (
                tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_accessor[9]])
                == _binary_accessor[10]
            )
            and (dict.get(_binary_accessor[2], "get_original_endpoint") is _binary_accessor[0])
            and (_binary_accessor[0].__code__ is _binary_accessor[1])
            and (_binary_accessor[0].__globals__ is _binary_accessor[2])
            and (_binary_accessor[0].__defaults__ is _binary_accessor[3])
            and (_binary_accessor[0].__kwdefaults__ is _binary_accessor[4])
        ):
            raise ValueError("original_binary_endpoint_accessor_changed")
        # Resolve through the authenticated registry, not the mutable imported name.
        _binary_profiles = _binary_accessor[0](
            "core.audit.original_binary_input", "original_binary_pipeline"
        )
        # Validate every recorded function profile, including wrapped functions.
        # Profile fields: binding namespace/name (0/1), function/code/globals (2/3/4),
        # positional defaults (5), keyword defaults and saved items (6/7),
        # closure and saved cell contents (8/9), and __wrapped__ (10).
        # Keep all([...]) eager: every profile is checked before accepting the set.
        if not (
            type(_binary_profiles) is tuple
            and 0 < len(_binary_profiles) <= 16
            and all(
                [
                    type(_binary_profile) is tuple
                    and len(_binary_profile) == 11
                    and (type(_binary_profile[2]) is _BinaryFunctionType)
                    and (type(_binary_profile[4]) is dict)
                    and frozenset(map(id, map(type, dict.keys(_binary_profile[4])))).issubset(
                        (id(str),)
                    )
                    and (
                        # The exported name must still point to the recorded function.
                        _binary_profile[0] is None
                        or (
                            type(_binary_profile[0]) is dict
                            and frozenset(
                                map(id, map(type, dict.keys(_binary_profile[0])))
                            ).issubset((id(str),))
                            and (dict.get(_binary_profile[0], _binary_profile[1]) is _binary_profile[2])
                        )
                    )
                    and (
                        # Keyword defaults must retain both their object and saved entries.
                        _binary_profile[6] is None
                        or (
                            type(_binary_profile[6]) is dict
                            and len(_binary_profile[6]) == len(_binary_profile[7])
                            and frozenset(
                                map(id, map(type, dict.keys(_binary_profile[6])))
                            ).issubset((id(str),))
                            and all(
                                [
                                    dict.__contains__(_binary_profile[6], _binary_pk)
                                    and dict.__getitem__(_binary_profile[6], _binary_pk)
                                    is _binary_pv
                                    for _binary_pk, _binary_pv in _binary_profile[7]
                                ]
                            )
                        )
                    )
                    and (
                        # Closure cells must retain their recorded objects.
                        _binary_profile[8] is None
                        or (
                            len(_binary_profile[8]) == len(_binary_profile[9])
                            and all(
                                [
                                    _binary_pc.cell_contents is _binary_pv
                                    for _binary_pc, _binary_pv in zip(
                                        _binary_profile[8], _binary_profile[9]
                                    )
                                ]
                            )
                        )
                    )
                    and (type(_binary_profile[2].__dict__) is dict)
                    and frozenset(
                        map(id, map(type, dict.keys(_binary_profile[2].__dict__)))
                    ).issubset((id(str),))
                    # Check decorator wrapping and the retained function definition.
                    and (dict.get(_binary_profile[2].__dict__, "__wrapped__") is _binary_profile[10])
                    and (_binary_profile[2].__code__ is _binary_profile[3])
                    and (_binary_profile[2].__globals__ is _binary_profile[4])
                    and (_binary_profile[2].__defaults__ is _binary_profile[5])
                    and (_binary_profile[2].__kwdefaults__ is _binary_profile[6])
                    and (_binary_profile[2].__closure__ is _binary_profile[8])
                    for _binary_profile in _binary_profiles
                ]
            )
        ):
            raise ValueError("original_binary_endpoint_definition_changed")
        # Call directly from this generator so the consumer retains the original
        # producer lifetime and exception propagation through the context manager.
        with _binary_profiles[0][2](*_binary_call_args, **_binary_call_kwargs):
            yield module, read
        if (not module.current() or not read.current()
                or not original_read.current() or not _definitions_current()
                or not copy_module.current() or not backend.current()):
            raise ValueError("binary pipeline changed during consumer callback")


from core.audit.original_binary_input import seal_original_binary_producer as seal_original_binary_producer
# contextmanager keeps the original generator in __wrapped__; custody checks it.
_binary_call_args = (
    original_raw_binary_cache.__wrapped__,  # type: ignore[attr-defined]
    _DEFINITIONS,
    _BINDINGS,
)
_binary_call_kwargs = {}
_binary_accessor = _BINARY_ACCESSOR_BINDING
# Validate the captured registry accessor before asking it for an endpoint.
# Accessor fields: function/code/globals/defaults (0..4), owning module/name
# (5/6), sys namespace/modules (7/8), closure/captured cell identities (9/10).
# Compare key types by identity, avoiding user-defined equality methods.
if not (
    type(_binary_accessor) is tuple
    and len(_binary_accessor) == 11
    and (type(_binary_accessor[0]) is _BinaryFunctionType)
    and (type(_binary_accessor[2]) is dict)
    and frozenset(map(id, map(type, dict.keys(_binary_accessor[2])))).issubset((id(str),))
    and (type(_binary_accessor[5]) is _BinaryModuleType)
    and (_BinaryModuleType.__getattribute__(_binary_accessor[5], "__dict__") is _binary_accessor[2])
    and (type(_binary_accessor[7]) is dict)
    and frozenset(map(id, map(type, dict.keys(_binary_accessor[7])))).issubset((id(str),))
    and (dict.get(_binary_accessor[7], "modules") is _binary_accessor[8])
    and (type(_binary_accessor[8]) is dict)
    and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_accessor[8]))))).issubset(
        (id(str),)
    )
    and (dict.get(_binary_accessor[8], _binary_accessor[6]) is _binary_accessor[5])
    # Check the captured closure, then the accessor definition itself.
    and (_binary_accessor[0].__closure__ is _binary_accessor[9])
    and (
        tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_accessor[9]])
        == _binary_accessor[10]
    )
    and (dict.get(_binary_accessor[2], "get_original_endpoint") is _binary_accessor[0])
    and (_binary_accessor[0].__code__ is _binary_accessor[1])
    and (_binary_accessor[0].__globals__ is _binary_accessor[2])
    and (_binary_accessor[0].__defaults__ is _binary_accessor[3])
    and (_binary_accessor[0].__kwdefaults__ is _binary_accessor[4])
):
    raise ValueError("original_binary_endpoint_accessor_changed")
# Resolve through the authenticated registry, not the mutable imported name.
_binary_profiles = _binary_accessor[0](
    "core.audit.original_binary_input", "seal_original_binary_producer"
)
# Validate every recorded function profile, including wrapped functions.
# Profile fields: binding namespace/name (0/1), function/code/globals (2/3/4),
# positional defaults (5), keyword defaults and saved items (6/7),
# closure and saved cell contents (8/9), and __wrapped__ (10).
# Keep all([...]) eager: every profile is checked before accepting the set.
if not (
    type(_binary_profiles) is tuple
    and 0 < len(_binary_profiles) <= 16
    and all(
        [
            type(_binary_profile) is tuple
            and len(_binary_profile) == 11
            and (type(_binary_profile[2]) is _BinaryFunctionType)
            and (type(_binary_profile[4]) is dict)
            and frozenset(map(id, map(type, dict.keys(_binary_profile[4])))).issubset(
                (id(str),)
            )
            and (
                # The exported name must still point to the recorded function.
                _binary_profile[0] is None
                or (
                    type(_binary_profile[0]) is dict
                    and frozenset(
                        map(id, map(type, dict.keys(_binary_profile[0])))
                    ).issubset((id(str),))
                    and (dict.get(_binary_profile[0], _binary_profile[1]) is _binary_profile[2])
                )
            )
            and (
                # Keyword defaults must retain both their object and saved entries.
                _binary_profile[6] is None
                or (
                    type(_binary_profile[6]) is dict
                    and len(_binary_profile[6]) == len(_binary_profile[7])
                    and frozenset(
                        map(id, map(type, dict.keys(_binary_profile[6])))
                    ).issubset((id(str),))
                    and all(
                        [
                            dict.__contains__(_binary_profile[6], _binary_pk)
                            and dict.__getitem__(_binary_profile[6], _binary_pk)
                            is _binary_pv
                            for _binary_pk, _binary_pv in _binary_profile[7]
                        ]
                    )
                )
            )
            and (
                # Closure cells must retain their recorded objects.
                _binary_profile[8] is None
                or (
                    len(_binary_profile[8]) == len(_binary_profile[9])
                    and all(
                        [
                            _binary_pc.cell_contents is _binary_pv
                            for _binary_pc, _binary_pv in zip(
                                _binary_profile[8], _binary_profile[9]
                            )
                        ]
                    )
                )
            )
            and (type(_binary_profile[2].__dict__) is dict)
            and frozenset(
                map(id, map(type, dict.keys(_binary_profile[2].__dict__)))
            ).issubset((id(str),))
            # Check decorator wrapping and the retained function definition.
            and (dict.get(_binary_profile[2].__dict__, "__wrapped__") is _binary_profile[10])
            and (_binary_profile[2].__code__ is _binary_profile[3])
            and (_binary_profile[2].__globals__ is _binary_profile[4])
            and (_binary_profile[2].__defaults__ is _binary_profile[5])
            and (_binary_profile[2].__kwdefaults__ is _binary_profile[6])
            and (_binary_profile[2].__closure__ is _binary_profile[8])
            for _binary_profile in _binary_profiles
        ]
    )
):
    raise ValueError("original_binary_endpoint_definition_changed")
# This must remain a direct module-level call. The sealing endpoint checks
# its immediate caller's frame to enroll the original producer exactly once.
_binary_profiles[0][2](*_binary_call_args, **_binary_call_kwargs)


class _NativeInventoryOperation:
    """One intended checklist operation, never key or launch authority."""

    def __init__(self, config, *, backend_path, timeout=300):
        self.config = config
        self.backend_path = backend_path
        self.timeout = timeout
        self.active = False
        self.entered = False
        self.observation = None
        self.completed = False

    def _identity(self):
        from threading import get_ident
        from core.coverage.journal_mac import _existing_task
        return (os.getpid(), get_ident(), _existing_task(),
                tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME")))

    def _require_owner(self, config):
        if type(self) is not _NativeInventoryOperation or not self.active:
            raise ValueError("active original native inventory operation required")
        current = self._identity()
        if (current[:2] != self.owner[:2] or current[2] is not self.owner[2]
                or current[3] != self.owner[3]
                or Path(config.target_path).resolve() != self.target
                or Path(config.out_dir).resolve() != self.output):
            raise ValueError("native inventory operation ownership changed")
        info = self.output.stat()
        if (info.st_dev, info.st_ino) != self.output_identity:
            raise ValueError("native inventory output identity changed")

    def _require_config(self, config):
        self._require_owner(config)
        if self.observation is not None:
            module, read = self.observation
            if not module.current() or not read.current():
                raise ValueError("native inventory setup is no longer current")

    def __enter__(self):
        from contextlib import ExitStack
        from core.inventory import checklist_frame_mac
        from core.json.bounded import load_json_bounded
        if type(self) is not _NativeInventoryOperation or self.entered:
            raise ValueError("native inventory operation cannot be reentered")
        self.entered = True
        if type(self.timeout) is not int or not 1 <= self.timeout <= 3600:
            raise ValueError("binary extraction timeout outside 1..3600 seconds")
        self.target = Path(self.config.target_path).resolve()
        self.output = Path(self.config.out_dir).resolve()
        self.backend = Path(_headless._selected_headless(self.backend_path)).resolve()
        options_path = self.output / "audit-run-config.json"
        options = load_json_bounded(options_path, max_bytes=1024 * 1024)
        # The physical run-config location binds the output. No optional JSON
        # output field or caller boolean supplies publication authority.
        if (type(options) is not dict or type(options.get('target_path')) is not str
                or Path(options['target_path']).resolve() != self.target
                or type(options.get('binary_native_backend_path')) is not str
                or Path(options['binary_native_backend_path']).resolve() != self.backend
                or options_path.parent.resolve() != self.output):
            raise ValueError('original binary run configuration unavailable')
        info = self.output.stat()
        self.output_identity = (info.st_dev, info.st_ino)
        self.owner = self._identity()
        # Outside original material/verification/descriptor/artifact scopes.
        # Availability is DATA; every later write and child retains its guards.
        checklist_frame_mac.prepare_frame_key()
        self.stack = ExitStack()
        self.active = True
        try:
            self._require_config(self.config)
        except BaseException:
            self.active = False
            raise
        return self

    def _complete_success(self, validation=None):
        """Retire the original successful producer without injecting wrapper faults."""
        trace = BaseException.__dict__["__traceback__"].__get__
        if self.completed:
            if validation is not None:
                raise BaseException.with_traceback(validation, trace(validation, BaseException))
            return False
        if validation is None:
            try:
                self._require_config(self.config)
            except BaseException as error:
                validation = error
        cleanup = None
        suppressed = False
        try:
            # The consumer body succeeded. The original producer must receive
            # that success and run its own existing post-yield validation.
            suppressed = self.stack.__exit__(None, None, None)
        except BaseException as error:
            cleanup = error
        finally:
            self.completed = True
            self.observation = None
            self.active = False
        protected = lambda error: (not isinstance(error, Exception)
                                   or isinstance(error, _NativeOperationBudgetExceeded))
        selected = validation
        if cleanup is not None and (selected is None or not protected(selected)):
            selected = cleanup
        if selected is None:
            return suppressed
        other = cleanup if selected is validation else validation
        if other is not None and other is not selected:
            raise BaseException.with_traceback(
                selected, trace(selected, BaseException)) from other
        raise BaseException.with_traceback(selected, trace(selected, BaseException))

    def __exit__(self, kind, value, traceback):
        if self.completed:
            return False
        if value is None:
            return self._complete_success()
        trace = BaseException.__dict__["__traceback__"].__get__
        primary, primary_trace = value, traceback
        cleanup = None
        suppressed = False
        try:
            try:
                suppressed = self.stack.__exit__(
                    type(primary) if primary is not None else None,
                    primary, primary_trace)
            except BaseException as error:
                cleanup = error
        finally:
            self.completed = True
            self.observation = None
            self.active = False
        protected = lambda error: (not isinstance(error, Exception)
                                   or isinstance(error, _NativeOperationBudgetExceeded))
        selected = primary
        if cleanup is not None and (selected is None
                or not protected(selected) and protected(cleanup)):
            selected = cleanup
        if selected is None:
            return suppressed
        if selected is value and cleanup is None:
            return suppressed
        other = cleanup if selected is primary else primary
        if other is not None and other is not selected:
            raise BaseException.with_traceback(
                selected, trace(selected, BaseException)) from other
        raise BaseException.with_traceback(selected, trace(selected, BaseException))

    @contextmanager
    def setup(self):
        """Lazily yield actual export facts under their original read lifetime."""
        self._require_config(self.config)
        if self.observation is not None:
            yield self.observation
            try:
                self._require_config(self.config)
            except BaseException as error:
                self._complete_success(error)
            return
        observation = self.stack.enter_context(original_raw_binary_cache(
            self.target, self.output, backend_path=self.backend, timeout=self.timeout))
        self.observation = observation
        try:
            self._require_config(self.config)
        except BaseException as error:
            self._complete_success(error)
        yield observation
        try:
            self._require_config(self.config)
        except BaseException as error:
            self._complete_success(error)

    def publish_derived_inventory(self, document):
        """Publish the actual derived checklist at this operation's output."""
        self._require_config(self.config)
        if self.observation is None:
            raise ValueError("original native setup required for derived publication")
        from core.inventory import save_checklist
        return save_checklist(self.output, document)

    def rebase_existing_inventory(self, config):
        self._require_config(config)
        if self.observation is None:
            raise ValueError("original native setup required for rebase")
        module, read = self.observation
        from core.audit.binary_context import rebase_inventory_to_database
        if rebase_inventory_to_database(
                config.inventory, read.database, module_sha256=module.sha256):
            self.publish_derived_inventory(config.inventory)


def original_native_inventory_operation(config, *, backend_path, timeout=300):
    """Own lazy setup and intended publication, not generic raw-cache intent."""
    return _NativeInventoryOperation(config, backend_path=backend_path, timeout=timeout)


def run_native_binary_audit(config, review_fn, *, backend_path, on_progress=None, timeout=300):
    """Own direct native setup and publication before its first guarded work."""
    with original_native_inventory_operation(config, backend_path=backend_path,
                                              timeout=timeout) as operation:
        return _run_native_binary_audit_in_operation(
            config, review_fn, operation, on_progress=on_progress)


def _run_native_binary_audit_in_operation(config, review_fn, operation, *, on_progress=None):
    """Consume the same operation selected by the outer or direct caller."""
    from core.audit.original_binary_input import binary_dependency_snapshot as binary_dependency_snapshot
    from core.audit.orchestrator import run_orchestrator
    from core.json.bounded import load_json_bounded
    operation._require_config(config)
    with operation.setup() as (module,read):
        options_path=Path(config.out_dir)/"audit-run-config.json"
        options=load_json_bounded(options_path,max_bytes=1024*1024)
        if (type(options) is not dict or type(options.get('target_path')) is not str
                or Path(options['target_path']).resolve()!=module.resolved_path):
            raise ValueError('original binary run configuration unavailable')
        _binary_call_args = (module.resolved_path,)
        _binary_call_kwargs = {"files": []}
        _binary_accessor = _BINARY_ACCESSOR_BINDING
        if not (
            type(_binary_accessor) is tuple
            and len(_binary_accessor) == 11
            and (type(_binary_accessor[0]) is _BinaryFunctionType)
            and (type(_binary_accessor[2]) is dict)
            and frozenset(map(id, map(type, dict.keys(_binary_accessor[2])))).issubset(
                (id(str),)
            )
            and (type(_binary_accessor[5]) is _BinaryModuleType)
            and (
                _BinaryModuleType.__getattribute__(_binary_accessor[5], "__dict__")
                is _binary_accessor[2]
            )
            and (type(_binary_accessor[7]) is dict)
            and frozenset(map(id, map(type, dict.keys(_binary_accessor[7])))).issubset(
                (id(str),)
            )
            and (dict.get(_binary_accessor[7], "modules") is _binary_accessor[8])
            and (type(_binary_accessor[8]) is dict)
            and frozenset(
                map(id, map(type, dict.keys(dict.copy(_binary_accessor[8]))))
            ).issubset((id(str),))
            and (dict.get(_binary_accessor[8], _binary_accessor[6]) is _binary_accessor[5])
            and (_binary_accessor[0].__closure__ is _binary_accessor[9])
            and (
                tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_accessor[9]])
                == _binary_accessor[10]
            )
            and (dict.get(_binary_accessor[2], "get_original_endpoint") is _binary_accessor[0])
            and (_binary_accessor[0].__code__ is _binary_accessor[1])
            and (_binary_accessor[0].__globals__ is _binary_accessor[2])
            and (_binary_accessor[0].__defaults__ is _binary_accessor[3])
            and (_binary_accessor[0].__kwdefaults__ is _binary_accessor[4])
        ):
            raise ValueError("original_binary_endpoint_accessor_changed")
        _binary_profiles = _binary_accessor[0](
            "core.audit.original_binary_input", "binary_dependency_snapshot"
        )
        if not (
            type(_binary_profiles) is tuple
            and 0 < len(_binary_profiles) <= 16
            and all(
                [
                    type(_binary_profile) is tuple
                    and len(_binary_profile) == 11
                    and (type(_binary_profile[2]) is _BinaryFunctionType)
                    and (type(_binary_profile[4]) is dict)
                    and frozenset(map(id, map(type, dict.keys(_binary_profile[4])))).issubset(
                        (id(str),)
                    )
                    and (
                        _binary_profile[0] is None
                        or (
                            type(_binary_profile[0]) is dict
                            and frozenset(
                                map(id, map(type, dict.keys(_binary_profile[0])))
                            ).issubset((id(str),))
                            and (
                                dict.get(_binary_profile[0], _binary_profile[1])
                                is _binary_profile[2]
                            )
                        )
                    )
                    and (
                        _binary_profile[6] is None
                        or (
                            type(_binary_profile[6]) is dict
                            and len(_binary_profile[6]) == len(_binary_profile[7])
                            and frozenset(
                                map(id, map(type, dict.keys(_binary_profile[6])))
                            ).issubset((id(str),))
                            and all(
                                [
                                    dict.__contains__(_binary_profile[6], _binary_pk)
                                    and dict.__getitem__(_binary_profile[6], _binary_pk)
                                    is _binary_pv
                                    for _binary_pk, _binary_pv in _binary_profile[7]
                                ]
                            )
                        )
                    )
                    and (
                        _binary_profile[8] is None
                        or (
                            len(_binary_profile[8]) == len(_binary_profile[9])
                            and all(
                                [
                                    _binary_pc.cell_contents is _binary_pv
                                    for _binary_pc, _binary_pv in zip(
                                        _binary_profile[8], _binary_profile[9]
                                    )
                                ]
                            )
                        )
                    )
                    and (type(_binary_profile[2].__dict__) is dict)
                    and frozenset(
                        map(id, map(type, dict.keys(_binary_profile[2].__dict__)))
                    ).issubset((id(str),))
                    and (
                        dict.get(_binary_profile[2].__dict__, "__wrapped__")
                        is _binary_profile[10]
                    )
                    and (_binary_profile[2].__code__ is _binary_profile[3])
                    and (_binary_profile[2].__globals__ is _binary_profile[4])
                    and (_binary_profile[2].__defaults__ is _binary_profile[5])
                    and (_binary_profile[2].__kwdefaults__ is _binary_profile[6])
                    and (_binary_profile[2].__closure__ is _binary_profile[8])
                    for _binary_profile in _binary_profiles
                ]
            )
        ):
            raise ValueError("original_binary_endpoint_definition_changed")
        selected = _binary_profiles[0][2](*_binary_call_args, **_binary_call_kwargs)[5][0]
        options['binary_native_backend_path']=selected
        _json.save_json(options_path,options,stream=True)
        # The maintained builder may have recorded the ELF file's own vaddrs
        # (r2/objdump/nm) while this import rebased a PIE module to its own
        # image base. Every identity the run records — view issuance, the
        # publication scope, the journal staleness anchor — is bound to THIS
        # database, and the journal fold re-resolves anchors from the
        # PERSISTED checklist, so translate and re-persist before the
        # orchestrator builds its gap queue. No-op when the domains agree
        # (database-built checklists, non-PIE modules).
        operation.rebase_existing_inventory(config)
        return run_orchestrator(config,review_fn,on_progress=on_progress)
