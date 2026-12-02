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
        stream = open_regular(module.path, "rb")
        if stream is None:
            raise ValueError("binary module unavailable before copy")
        digest = sha256()
        copied = 0
        with stream:
            if _version(os.fstat(stream.fileno())) != module.version:
                raise ValueError("binary module changed before copy")
            with os.fdopen(open_exclusive_artifact(raw), "wb") as target:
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
        with ((_binary_call_args:=(module,copy_module,original_read,read,backend)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','original_binary_pipeline') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id, map(type, dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
            yield module, read
        if (not module.current() or not read.current()
                or not original_read.current() or not _definitions_current()
                or not copy_module.current() or not backend.current()):
            raise ValueError("binary pipeline changed during consumer callback")


from core.audit.original_binary_input import seal_original_binary_producer as seal_original_binary_producer
((_binary_call_args:=(original_raw_binary_cache.__wrapped__,_DEFINITIONS,_BINDINGS)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','seal_original_binary_producer') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id, map(type, dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]  # type: ignore[attr-defined]  # contextmanager retains original generator in __wrapped__; runtime custody checks it.


def run_native_binary_audit(config, review_fn, *, backend_path, on_progress=None, timeout=300):
    """Run the actual ordinary orchestrator inside a fresh raw producer lifetime.

    This explicit original API never upgrades a pre-existing cache/project. It
    records the actual selected absolute backend before the unchanged normal
    factory binds its configuration; all SDK/call/cost/deadline guards remain.
    """
    from core.audit.original_binary_input import binary_dependency_snapshot as binary_dependency_snapshot
    from core.audit.orchestrator import run_orchestrator
    from core.json.bounded import load_json_bounded
    with original_raw_binary_cache(config.target_path,config.out_dir,
            backend_path=backend_path,timeout=timeout) as (module,read):
        options_path=Path(config.out_dir)/"audit-run-config.json"
        options=load_json_bounded(options_path,max_bytes=1024*1024)
        if (type(options) is not dict or type(options.get('target_path')) is not str
                or Path(options['target_path']).resolve()!=module.resolved_path):
            raise ValueError('original binary run configuration unavailable')
        selected=((_binary_call_args:=(module.resolved_path,)),(_binary_call_kwargs:={'files':[]}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_dependency_snapshot') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id, map(type, dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4][5][0]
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
        from core.audit.binary_context import rebase_inventory_to_database
        from core.inventory import save_checklist
        if rebase_inventory_to_database(
                config.inventory,read.database,module_sha256=module.sha256):
            save_checklist(config.out_dir,config.inventory)
        return run_orchestrator(config,review_fn,on_progress=on_progress)
