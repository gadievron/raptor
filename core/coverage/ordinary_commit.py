"""Admission of NEW ordinary-G journal rows; descriptor/JSON is not a grant.

Old rows and the original Full writer retain their original behavior. Pending
G rows are accounting/diagnostic data only until their exact original native
producer's same-run commit artifact authenticates the complete signed row.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import math
from threading import RLock
from types import GetSetDescriptorType, MemberDescriptorType
from weakref import ref
_FINITE = math.isfinite
_IDENTITY_LOCK = RLock()
_G_FAMILY_SEEN = {}  # type: dict[int, tuple[ref[object], bool]]

KEY = "ordinary_initial_publication"
ROLE = "original-ordinary-g-commit-v2"
MAX_ARTIFACT = 16384
_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_DESCRIPTOR_KEYS = frozenset(("version", "role", "commit_id", "run_binding", "occurrence",
    "owner_generation", "pass_id", "attempt_id", "native_material", "processed_material",
    "accounting_complete", "disposition", "predecessor_commit", "new_spend_usd", "contributors"))
_BINARY_DESCRIPTOR_KEYS = _DESCRIPTOR_KEYS | {"binary_anchor"}
_BINARY_ANCHOR = re.compile(r"bin:(?:ctxinputs1:[0-9a-f]{64}:)?inputs3:[0-9a-f]{64}:[0-9a-f]{64}:[0-9a-f]{64}:decompilation:[0-9a-f]{64}:[0-9a-f]{64}:[0-9a-f]+:[0-9a-f]+\Z")
_ARTIFACT_KEYS = frozenset(("version", "role", "commit_id", "run_binding", "signed_row_sha256",
    "descriptor_sha256", "linearization", "integrity"))


def _owner_stop(error):
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    return (not isinstance(error, Exception)
        or isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)))


def _close_preserving(close, primary):
    try:
        close()
    except BaseException as cleanup:
        if primary is None or (_owner_stop(cleanup) and not _owner_stop(primary)):
            raise
        try:
            BaseException.add_note(primary, "ordinary commit owned close failed")
        except BaseException:
            pass


def _strict_sync_directory(path):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    primary = None
    try:
        os.fsync(fd)
    except BaseException as error:
        primary = error
        raise
    finally:
        _close_preserving(lambda: os.close(fd), primary)


def _bounded(value):
    return _closed_json(value)


def _canonical(value):
    closed = _closed_json(value)
    return json.dumps(closed,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")


def signed_row_sha256(raw):
    # Unlike journal_mac.row_sha256, this ALSO binds the actual row token.
    return hashlib.sha256(_canonical(raw)).hexdigest()


def has_descriptor(entry):
    try:
        if type(entry) is dict:
            if len(entry) > 20000:
                return True  # Malformed DATA cannot silently downgrade family.
            pairs = tuple(dict.items(entry))
            if any(type(key) is not str for key,_ in pairs):
                return True
            top = dict(pairs)
        else:
            top = _entry_fields(entry)
        history = top.get("review_claims")
        if type(history) is not dict:
            return False
        if len(history) > 20000:
            return True
        pairs = tuple(dict.items(history))
        if any(type(key) is not str for key,_ in pairs):
            return True
        current = any(key == KEY for key,_ in pairs)
        if type(entry) is not dict:
            if current:
                _identity_set(_G_FAMILY_SEEN,entry,True)
            return current or _identity_get(_G_FAMILY_SEEN,entry,False) is True
        return current
    except Exception as error:
        if _owner_stop(error):
            raise
        return True


def ordinary_run_binding_data(value):
    """Closed DATA shape of maintained audit_log_run_binding's resolved path.

    Pure lexical validation only. Actual caller-derived root/path comparison
    and the separate G artifact MAC are still mandatory admission conditions.
    Never resolve a supplied descriptor path while holding semantic owners.
    """
    if (type(value) is not str or not 0 < len(value) <= 4096
            or not value.startswith('/') or '\x00' in value):
        return False
    if value == '/':
        return True
    parts = value.split('/')
    return all(part and part not in ('.','..') for part in parts[1:])


def descriptor(entry):
    raw = _raw_snapshot(entry)
    history = raw.get("review_claims")
    value = (history.get(KEY) if type(history) is dict
        and type(history.get("version")) is int and history["version"] == 1
        and history.get("role") == "review-history-only" else None)
    binary = (type(value) is dict and type(value.get("version")) is int
        and value['version']==3 and frozenset(value)==_BINARY_DESCRIPTOR_KEYS
        and type(value.get('binary_anchor')) is str
        and _BINARY_ANCHOR.fullmatch(value['binary_anchor']) is not None
        and raw.get('source_hash')==value['binary_anchor'])
    if (type(value) is not dict
            or frozenset(value) != (_BINARY_DESCRIPTOR_KEYS if binary else _DESCRIPTOR_KEYS)
            or type(value.get("version")) is not int or value["version"] != (3 if binary else 2)
            or type(value.get("accounting_complete")) is not bool
            or type(value.get('new_spend_usd')) not in (int,float) or not _FINITE(value['new_spend_usd'])
            or value['new_spend_usd']<0 or type(value.get('contributors')) is not list
            or not 1<=len(value['contributors'])<=(48 if value.get('disposition')=='actual-original-study-panel-continuation' else 32)
            or value.get("disposition") not in ("original-single-native-completion",
                "actual-original-source-panel-completion", "actual-original-source-panel-postloop-processing",
                "actual-original-panel-publication-retry",
                "actual-original-forced-source-panel-replacement",
                "actual-original-caller-panel-continuation", "actual-original-study-panel-continuation",
                "actual-original-refinement-merge", "actual-original-clean-check-retained-prior",
                "retained-prior-after-original-failed-generation", "actual-original-postloop-processing",
                "actual-original-authenticated-cache-replay", "actual-maintained-fold-import",
                "actual-original-scalar-continuation", "actual-original-failed-review-recovery",
                "actual-original-callee-continuation", "actual-original-binary-callee-continuation")
            or value.get("role") != ROLE
            or type(value.get("commit_id")) is not str or _HEX32.fullmatch(value["commit_id"]) is None
            or not ordinary_run_binding_data(value.get("run_binding"))
            or type(value.get("owner_generation")) is not int
            or (value["owner_generation"] < 1 and not (value["owner_generation"] == 0
                and value.get("disposition") == "actual-maintained-fold-import"))
            or any(type(value.get(key)) is not str or not 0 < len(value[key]) <= 256
                   for key in ("pass_id", "attempt_id"))
            or any(type(value.get(key)) is not str or _HEX64.fullmatch(value[key]) is None
                   for key in ("native_material", "processed_material"))):
        return None
    occurrence = value.get("occurrence")
    if (type(occurrence) is not list or len(occurrence) != 3
            or any(type(part) is not str or not 0 < len(part) <= 4096 for part in occurrence[:2])
            or type(occurrence[2]) is not int
            or (occurrence[2] != 0 if binary else occurrence[2] < 1)
            or (binary and not (occurrence[0].startswith('binary:') and len(occurrence[0])>7))
            or occurrence != [raw.get("file"), raw.get("function"), raw.get("line_start")]):
        return None
    _bounded(value)
    if not _predecessor_shape(value['predecessor_commit']):
        return None
    return value


def _artifact_relative(value):
    return "ordinary-commits/" + value["commit_id"] + ".json"


def _read_artifact(root, value):
    from core.source import open_regular_beneath
    stream = open_regular_beneath(root, _artifact_relative(value), "rb")
    if stream is None:
        return None
    primary = None
    try:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or not 0 < info.st_size <= MAX_ARTIFACT):
            return None
        raw = stream.read(MAX_ARTIFACT + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) > MAX_ARTIFACT or (info.st_dev, info.st_ino, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns) != (after.st_dev, after.st_ino,
                after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            return None
    except BaseException as error:
        primary = error
        raise
    finally:
        _close_preserving(stream.close, primary)
    artifact = json.loads(raw)
    return artifact if type(artifact) is dict else None


def _committed_snapshot_result(entry, *, out_dir=None):
    """Serve the EXACT verified owned DATA snapshot, never a live input alias.

    Legacy rows retain their original behavior. A NEW G row is deep-captured
    before all artifact I/O; neither live-field mutation during that I/O nor
    caller mutation of a returned snapshot changes another serve's DATA.
    """
    if not has_descriptor(entry):
        return entry,None
    captured_cost = None
    try:
        from . import journal_mac
        if type(entry) is dict:
            captured = None
            raw = _closed_json(entry)
        else:
            captured = _closed_json(_entry_fields(entry))
            raw = {name:value for name,value in captured.items() if value is not None}
            raw["schema_version"] = captured["schema_version"]
        cost = raw.get("cost_usd")
        if type(cost) in (int,float) and _FINITE(cost) and cost >= 0:
            captured_cost = cost
        value = descriptor(raw)
        # Authenticate namespace before any descriptor-controlled filesystem read.
        if value is None or not journal_mac.verify_row(raw, raw.get("integrity")):
            return None,captured_cost
        run_path = raw.get("run_path")
        if type(run_path) is not str or not Path(run_path).is_absolute():
            return None,captured_cost
        root = Path(run_path).resolve()
        if out_dir is not None and Path(out_dir).resolve() != root:
            return None,captured_cost
        binding = journal_mac.audit_log_run_binding(root)
        if binding != value["run_binding"]:
            return None,captured_cost
        artifact = _read_artifact(root, value)
        if (artifact is None or frozenset(artifact) != _ARTIFACT_KEYS
                or artifact.get("version") != 1 or type(artifact.get("version")) is not int
                or artifact.get("role") != ROLE or artifact.get("commit_id") != value["commit_id"]
                or artifact.get("run_binding") != binding
                or artifact.get("linearization") != "original-ordinary-g-cas-v1"
                or artifact.get("signed_row_sha256") != signed_row_sha256(raw)
                or artifact.get("descriptor_sha256") != hashlib.sha256(_canonical(value)).hexdigest()
                or not journal_mac.verify_ordinary_commit(artifact, artifact.get("integrity"), binding)):
            return None,captured_cost
        if not predecessor_admitted(value['predecessor_commit'],root):
            return None,captured_cost
        if captured is None:
            return raw,captured_cost
        served = _construct_g_record(_original_journal_layout(),captured)
        _identity_set(_G_FAMILY_SEEN,served,True)
        return served,captured_cost
    except Exception as error:
        if _owner_stop(error):
            raise
        return None,captured_cost




def committed_snapshot(entry, *, out_dir=None):
    """The exact verified clone. Predicate-only admission cannot serve DATA."""
    return _committed_snapshot_result(entry,out_dir=out_dir)[0]


def row_admitted(entry, *, out_dir=None):
    """Predicate only. Consumers MUST serve committed_snapshot's owned return."""
    return committed_snapshot(entry,out_dir=out_dir) is not None


def filter_load(out_dir,loaded):
    """Serve the SAME owned admitted clone and retain incomplete accounting."""
    from .journal import JournalLoad
    entries,pending,incomplete=[],[],[]
    changed=False;pending_cost=0.0
    for entry in loaded.entries:
        if not has_descriptor(entry):
            entries.append(entry)
            continue
        changed=True
        admitted,captured_cost=_committed_snapshot_result(entry,out_dir=out_dir)
        if admitted is None:
            pending.append(entry)
            if captured_cost is not None:pending_cost+=captured_cost
        else:
            entries.append(admitted)
            if descriptor(admitted)['accounting_complete'] is False:
                incomplete.append(admitted)
    if not changed:return loaded
    notes=[] if loaded.reason is None else [loaded.reason]
    if pending:notes.append('ordinary_commit_pending')
    if incomplete:notes.append('ordinary_accounting_incomplete')
    return JournalLoad(entries=entries,complete=loaded.complete and not pending and not incomplete,
        pruned=loaded.pruned,reason=';'.join(notes) or None,
        ordinary_pending=loaded.ordinary_pending+len(pending),
        ordinary_pending_cost_usd=loaded.ordinary_pending_cost_usd+pending_cost)


def require_no_reuse(entry):
    if has_descriptor(entry):
        raise ValueError("ordinary_G_zero_cost_reuse_and_reemission_unsupported")


def require_no_transform(entry):
    if has_descriptor(entry):
        raise ValueError("ordinary_G_lossy_transform_unsupported")


def write_original_commit(snapshot):
    """Only an exact actual semantic-CAS snapshot may mint this artifact."""
    from core.audit.ordinary_primary_publication import original_commit_payload
    from . import journal_mac
    from core.atomic_fs import write_bytes_atomically
    # This original producer reader verifies private exact snapshot registration;
    # arbitrary caller payload, a signed row or public ACK cannot mint a commit.
    root, value, raw, payload = original_commit_payload(snapshot)
    token = journal_mac.mint_ordinary_commit(payload, value["run_binding"])
    if token is None:
        raise ValueError("ordinary_commit_signing_key_unavailable")
    document = {**payload, "integrity": token}
    encoded = _canonical(document)
    if len(encoded) > MAX_ARTIFACT:
        raise ValueError("ordinary_commit_artifact_bound")
    path = root / _artifact_relative(value)
    write_bytes_atomically(path, encoded, root=root, replace=False, mode=0o600)
    # Atomic helper has best-effort parent fsync; live durable ACK is STRICT.
    _strict_sync_directory(path.parent)
    _strict_sync_directory(root)
    if _read_artifact(root, value) != document or not row_admitted(raw, out_dir=root):
        raise ValueError("ordinary_commit_readback_unavailable")
    return document


def _predecessor_shape(value,depth=0):
    if value is None:
        return True
    if depth>=8 or type(value) is not dict:return False
    if frozenset(value)==frozenset(('parents',)):
        parents=value['parents']
        return (type(parents)is list and 1<=len(parents)<=2
            and all(_predecessor_shape(parent,depth+1) for parent in parents))
    if frozenset(value) not in (
            frozenset(('descriptor','row_sha256')),frozenset(('descriptor','row_sha256','origin_run'))):
        return False
    if 'origin_run' in value and (type(value['origin_run'])is not str
            or not 0<len(value['origin_run'])<=4096 or not Path(value['origin_run']).is_absolute()):
        return False
    parent=value['descriptor']
    if type(parent) is not dict:
        return False
    # Binary-family descriptors extend the source form with binary_anchor
    # (version 3); admission's descriptor() accepts both — mirror it here.
    # Anchor-to-row equality stays with the artifact MAC, which binds the
    # exact originally signed row; this check is lexical shape only.
    keys=frozenset(parent)
    binary=keys==_BINARY_DESCRIPTOR_KEYS
    if (type(value['row_sha256']) is not str or _HEX64.fullmatch(value['row_sha256']) is None
            or (not binary and keys!=_DESCRIPTOR_KEYS)
            or type(parent.get('version')) is not int or parent['version']!=(3 if binary else 2)
            or (binary and (type(parent.get('binary_anchor')) is not str
                or _BINARY_ANCHOR.fullmatch(parent['binary_anchor']) is None))
            or parent.get('role')!=ROLE or type(parent.get('accounting_complete')) is not bool
            or type(parent.get('commit_id')) is not str or _HEX32.fullmatch(parent['commit_id']) is None
            or not ordinary_run_binding_data(parent.get('run_binding'))):
        return False
    return _predecessor_shape(parent.get('predecessor_commit'),depth+1)


def predecessor_admitted(dependency,root):
    """No derivative row can launder a removed/replaced original G artifact.

    Descriptor recursion is bounded/closed before filesystem work. Artifact MAC
    binds parent descriptor SHA and exact originally signed row SHA in SAME run.
    No receipt/dict can itself grant a new result or native return.
    """
    if not _predecessor_shape(dependency):
        return False
    from . import journal_mac
    remaining=[(dependency,root)]
    seen=set()
    count=0
    while remaining:
        current,current_root=remaining.pop()
        if current is None:continue
        count+=1
        if count>32:return False
        if frozenset(current)==frozenset(('parents',)):
            remaining.extend((parent,current_root) for parent in current['parents'])
            continue
        if 'origin_run' in current:current_root=Path(current['origin_run'])
        binding=journal_mac.audit_log_run_binding(current_root)
        parent=current['descriptor'];identity=parent['commit_id']
        seen_key=(binding,identity,current['row_sha256'],hashlib.sha256(_canonical(parent)).hexdigest())
        if parent['run_binding']!=binding:return False
        if seen_key in seen:
            # Shared ancestors may be referenced by two independently sealed
            # branches. Shape depth is closed above; each identity is checked
            # once against its exact original row and descriptor.
            continue
        seen.add(seen_key)
        artifact=_read_artifact(current_root,parent)
        if (artifact is None or frozenset(artifact)!=_ARTIFACT_KEYS
                or artifact.get('role')!=ROLE or artifact.get('version')!=1
                or type(artifact.get('version')) is not int
                or artifact.get('commit_id')!=identity or artifact.get('run_binding')!=binding
                or artifact.get('linearization')!='original-ordinary-g-cas-v1'
                or artifact.get('signed_row_sha256')!=current['row_sha256']
                or artifact.get('descriptor_sha256')!=hashlib.sha256(_canonical(parent)).hexdigest()
                or not journal_mac.verify_ordinary_commit(artifact,artifact.get('integrity'),binding)):
            return False
        remaining.append((parent['predecessor_commit'],current_root))
    return True

_ABSENT = object()


class _DictionaryDescriptorProbe:
    pass


_SHARED_DICTIONARY_DESCRIPTOR = type.__getattribute__(
    _DictionaryDescriptorProbe, '__dict__')['__dict__']
if (type(_SHARED_DICTIONARY_DESCRIPTOR) is not GetSetDescriptorType
        or _SHARED_DICTIONARY_DESCRIPTOR.__objclass__ is not object
        or _SHARED_DICTIONARY_DESCRIPTOR.__name__ != '__dict__'):
    _SHARED_DICTIONARY_DESCRIPTOR = None


def _capture_g_layout(cls, names):
    """Original definition-epoch DATA layout, never an issuer/grant."""
    if (type(cls) is not type or type(names) is not tuple or len(names) > 256
            or any(type(name) is not str or not name or len(name) > 128 for name in names)):
        raise ValueError('ordinary_G_closed_layout_shape')
    namespace = type.__getattribute__(cls, '__dict__')
    mro = type.__getattribute__(cls, '__mro__')
    dictionary = None
    for declaring_owner in mro:
        owner_namespace = type.__getattribute__(declaring_owner, '__dict__')
        if '__dict__' not in owner_namespace:
            continue
        dictionary = owner_namespace['__dict__']
        if (type(dictionary) is not GetSetDescriptorType
                or (dictionary.__objclass__ is not declaring_owner
                    and not (dictionary is _SHARED_DICTIONARY_DESCRIPTOR
                             and dictionary.__objclass__ is object))
                or dictionary.__name__ != '__dict__'):
            raise ValueError('ordinary_G_original_dictionary_descriptor')
        break
    if dictionary is not None:
        slots = None
    else:
        slots = tuple(namespace.get(name) for name in names)
        if any(type(slot) is not MemberDescriptorType or slot.__objclass__ is not cls for slot in slots):
            raise ValueError('ordinary_G_original_member_descriptor')
    observed = []
    special = ('__eq__','__hash__','__getattribute__','__getattr__','__del__',
        '__new__','__init__','__post_init__','__setattr__','__delattr__')
    for base in mro:
        data = type.__getattribute__(base, '__dict__')
        if data.get('__del__', _ABSENT) is not _ABSENT:
            raise ValueError('ordinary_G_data_finalizer_unsupported')
        # Includes subclass ABSENCE as well as the original declaring owner.
        observed.append((base, '__dict__', data.get('__dict__', _ABSENT)))
        for name in (*names, *special):
            value = data.get(name, _ABSENT)
            if (name not in special and value is not _ABSENT
                    and type(value) not in (str,int,float,bool,type(None),MemberDescriptorType)
                    and not (type(value) is tuple and len(value) == 0)):
                raise ValueError('ordinary_G_data_property_not_original')
            observed.append((base,name,value))
    return cls,names,mro,dictionary,slots,tuple(observed)


def _check_g_layout(layout):
    cls,names,mro,dictionary,slots,observed = layout
    if (type.__getattribute__(cls,'__mro__') is not mro
            or any(type.__getattribute__(base,'__dict__').get(name,_ABSENT) is not original
                   for base,name,original in observed)
            or (dictionary is not None
                and (type(dictionary) is not GetSetDescriptorType
                    or dictionary.__name__ != '__dict__'
                    or not any(base is dictionary.__objclass__ for base in mro)
                    or (type.__getattribute__(dictionary.__objclass__,'__dict__').get('__dict__') is not dictionary
                        and not (dictionary is _SHARED_DICTIONARY_DESCRIPTOR
                                 and dictionary.__objclass__ is object))))):
        raise ValueError('ordinary_G_original_layout_changed')


def _read_g_fields(value, layout):
    cls,names,mro,dictionary,slots,observed = layout
    if type(value) is not cls:
        raise ValueError('ordinary_G_original_instance_changed')
    _check_g_layout(layout)
    if dictionary is None:
        return {name:MemberDescriptorType.__get__(slot,value,cls) for name,slot in zip(names,slots)}
    raw = GetSetDescriptorType.__get__(dictionary,value,cls)
    if type(raw) is not dict or len(raw) > 512:
        raise ValueError('ordinary_G_instance_dictionary_bound')
    length = len(raw)
    pairs = tuple(dict.items(raw))
    if len(pairs) != length or any(type(key) is not str for key,_ in pairs):
        raise ValueError('ordinary_G_instance_dictionary_keys')
    closed = dict(pairs)
    return {name:closed[name] for name in names}


def _construct_g_record(layout, values):
    """Original private DATA allocation via retained C slots, never an issuer."""
    cls,names,_mro,dictionary,slots,_observed = layout
    if type(values) is not dict or len(values) != len(names):
        raise ValueError('ordinary_G_original_record_fields')
    rows = tuple(dict.items(values))
    if (len(rows) != len(names) or any(type(key) is not str for key,_ in rows)
            or frozenset(key for key,_ in rows) != frozenset(names)):
        raise ValueError('ordinary_G_original_record_keys')
    closed = dict(rows)
    _check_g_layout(layout)
    record = object.__new__(cls)
    if slots is None:
        raw = GetSetDescriptorType.__get__(dictionary,record,cls)
        if type(raw) is not dict or raw:
            raise ValueError('ordinary_G_fresh_original_dictionary')
        for name in names:
            dict.__setitem__(raw,name,closed[name])
    else:
        for name,slot in zip(names,slots):
            MemberDescriptorType.__set__(slot,record,closed[name])
    return record


def _identity_get(registry,key,default=None):
    with _IDENTITY_LOCK:
        row = dict.get(registry,id(key))
        return row[1] if row is not None and row[0]() is key else default


def _identity_set(registry,key,value):
    identity = id(key)
    def gone(original):
        with _IDENTITY_LOCK:
            row = dict.get(registry,identity)
            if row is not None and row[0] is original:
                dict.pop(registry,identity,None)
    with _IDENTITY_LOCK:
        dict.__setitem__(registry,identity,(ref(key,gone),value))


def _identity_pop(registry,key,default=None):
    with _IDENTITY_LOCK:
        row = dict.get(registry,id(key))
        if row is not None and row[0]() is key:
            dict.pop(registry,id(key),None)
            return row[1]
        return default


def _g_builtin_pin(value):
    """One-pass exact closed data with original G conditional-pin limits."""
    remaining = 4096
    text = 512 * 1024
    def reserve(count):
        nonlocal remaining
        if count > remaining:
            raise ValueError('ordinary_G_primitive_node_bound')
        remaining -= count
    def visit(item,depth,reserved=False):
        nonlocal text
        if not reserved:
            reserve(1)
        if depth > 32:
            raise ValueError('ordinary_G_primitive_depth_bound')
        kind = type(item)
        if item is None or kind is bool:
            return (kind,item)
        if kind is str:
            text -= len(item)
            if len(item) > 65536 or text < 0:
                raise ValueError('ordinary_G_primitive_text_bound')
            return (str,item)
        if kind is int:
            if not -2**256 < item < 2**256:
                raise ValueError('ordinary_G_primitive_integer_bound')
            return (int,item)
        if kind is float:
            if not _FINITE(item):
                raise ValueError('ordinary_G_nonfinite_data')
            return (float,item)
        if kind is tuple or kind is list:
            length = len(item)
            if length > 1024:
                raise ValueError('ordinary_G_primitive_sequence_bound')
            reserve(length)
            captured = tuple(item)
            if len(captured) != length:
                raise ValueError('ordinary_G_primitive_sequence_changed')
            return (kind,tuple(visit(child,depth+1,True) for child in captured))
        if kind is dict:
            length = len(item)
            if length > 1024:
                raise ValueError('ordinary_G_primitive_mapping_bound')
            reserve(length)
            captured = tuple(dict.items(item))
            if (len(captured) != length or any(type(key) is not str or len(key) > 4096 for key,_ in captured)):
                raise ValueError('ordinary_G_primitive_mapping_keys')
            text -= sum(len(key) for key,_ in captured)
            if text < 0:
                raise ValueError('ordinary_G_primitive_text_bound')
            pairs = [(key,visit(child,depth+1,True)) for key,child in captured]
            return (dict,tuple(sorted(pairs)))
        raise ValueError('ordinary_G_non_original_data')
    return visit(value,0)


_ROW_LAYOUT = None


def _bind_original_journal_layout(cls, names):
    import sys
    from types import ModuleType
    global _ROW_LAYOUT
    module = sys.modules.get('core.coverage.journal')
    frame = sys._getframe(1)
    if (type(module) is not ModuleType or frame.f_code.co_name != '<module>'
            or frame.f_globals is not vars(module) or vars(module).get('ReviewJournalEntry') is not cls
            or _ROW_LAYOUT is not None
            or Path(vars(module).get('__file__','')).resolve() != Path(__file__).with_name('journal.py').resolve()):
        raise ValueError('ordinary_G_journal_layout_not_original_definition')
    _ROW_LAYOUT = _capture_g_layout(cls,names)


def _original_journal_layout():
    if _ROW_LAYOUT is None:
        raise ValueError('ordinary_G_original_journal_layout_unavailable')
    return _ROW_LAYOUT


def _entry_fields(entry):
    layout = _original_journal_layout()
    return _read_g_fields(entry,layout)


def _closed_json(value):
    """Capture original cold JSON once before encoding; no live second pass."""
    remaining = 20000
    text = 0
    def reserve(count):
        nonlocal remaining
        if count > remaining:
            raise ValueError('ordinary_commit_allocation_bound')
        remaining -= count
    def capture(item,depth,reserved=False):
        nonlocal text
        if not reserved:
            reserve(1)
        if depth > 20:
            raise ValueError('ordinary_commit_data_bound')
        kind = type(item)
        if kind is str:
            text += len(item)
            if text > 2 * 1024 * 1024:
                raise ValueError('ordinary_commit_text_bound')
            return item
        if kind is dict:
            length = len(item)
            reserve(2 * length)
            rows = tuple(dict.items(item))
            if len(rows) != length or any(type(key) is not str for key,_ in rows):
                raise ValueError('ordinary_commit_mapping_type')
            return {capture(key,depth+1,True):capture(child,depth+1,True) for key,child in rows}
        if kind is list:
            length = len(item)
            reserve(length)
            children = tuple(item)
            if len(children) != length:
                raise ValueError('ordinary_commit_sequence_changed')
            return [capture(child,depth+1,True) for child in children]
        if kind is int:
            if item.bit_length() > 127:
                raise ValueError('ordinary_commit_integer_bound')
            return item
        if kind is float:
            if not _FINITE(item):
                raise ValueError('ordinary_commit_nonfinite')
            return item
        if item is None or kind is bool:
            return item
        raise ValueError('ordinary_commit_builtin_data_required')
    return capture(value,0)


def _g_clone_data(value):
    # The original G bounds still apply before an OWNED clone is encoded or
    # copied. Thaw only the captured immutable exact builtin pin, never live DATA.
    pin = _g_builtin_pin(value)
    def thaw(node):
        kind,body = node
        if kind is dict:
            return {key:thaw(child) for key,child in body}
        if kind is list:
            return [thaw(child) for child in body]
        if kind is tuple:
            return tuple(thaw(child) for child in body)
        return body
    return thaw(pin)


def _raw_snapshot(entry):
    if type(entry) is dict:
        return _closed_json(entry)
    fields = _entry_fields(entry)
    value = {key:child for key,child in fields.items() if child is not None}
    value['schema_version'] = fields['schema_version']
    return _closed_json(value)


