"""Original authenticated cache provenance; cached DATA is never a new SDK call.

A cache MAC alone is insufficient. A later original G commit must link exactly
that original uncached SDK response/cache slot before any replay can qualify.
"""
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import SEALED_CHECKER as _BINARY_CHECKER_BINDING, SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING, PEERS as _BINARY_ENDPOINT_PEERS

from dataclasses import dataclass, fields, MISSING
from contextvars import ContextVar
from contextlib import contextmanager
from pathlib import Path
from threading import RLock
from weakref import WeakKeyDictionary, ref
import hashlib
import json
import logging
import os
import stat
import sys

from core.coverage.ordinary_commit import (
    _capture_g_layout,_read_g_fields,_construct_g_record,_g_builtin_pin,_g_clone_data,
    _identity_get,_identity_set,_canonical,committed_snapshot,
)

_LOCK=RLock()
_WRITES={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_REPLAYS={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_OUTCOMES={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_CAPTURE=ContextVar('original_warm_cache_capture',default=None)
_LINK_ROLE='original-native-cache-to-G-commit-v1'
_MAX_LINK=262144
from .refutation_source import SourceIdentity as _SourceIdentity
_SOURCE_LAYOUT=_capture_g_layout(_SourceIdentity,('sha256','version'))
from .ordinary_primary_native import _MODEL_NORMALIZERS as _ORIGINAL_MODEL_NORMALIZERS


@dataclass(eq=False,slots=True,weakref_slot=True)
class _Capture:
    receipt: object
    active: bool=True
    replay: object=None
    normalizing: object=None
    normalized: object=None
    outcome: object=None
    annotated: object=None
    material: object=None
    issued: bool=False
    failed: bool=False


@dataclass(frozen=True,eq=False,slots=True,weakref_slot=True)
class _CacheWrite:
    client: object
    response: object
    key: str
    payload_sha256: str
    payload_pin: tuple
    slot_root: object
    model: str
    provider: str
    _pin: object=None


@dataclass(frozen=True,eq=False,slots=True,weakref_slot=True)
class _Replay:
    capture: object
    client: object
    response: object
    key: str
    result: object
    result_pin: tuple
    response_pin: tuple
    link: object
    link_pin: tuple
    _pin: object=None


_LAYOUTS={kind:_capture_g_layout(kind,tuple(field.name for field in fields(kind)))
          for kind in (_Capture,_CacheWrite,_Replay)}  # type: dict[type[_Capture] | type[_CacheWrite] | type[_Replay] | type[_Annotation] | type[_WarmEvidence], tuple[object, ...]]
_DEFAULTS={kind:tuple(field.default for field in fields(kind))for kind in _LAYOUTS}  # type: dict[type[_Capture] | type[_CacheWrite] | type[_Replay] | type[_Annotation] | type[_WarmEvidence], tuple[object, ...]]


def _new(kind,*args,**kwargs):
    names=_LAYOUTS[kind][1];defaults=_DEFAULTS[kind];values={}
    if len(args)>len(names) or any(type(name)is not str or name not in names for name in kwargs):
        raise ValueError('original warm closed constructor')
    for index,name in enumerate(names):
        if index<len(args):
            if name in kwargs:raise ValueError('original warm duplicate constructor')
            values[name]=args[index]
        elif name in kwargs:values[name]=kwargs[name]
        elif defaults[index] is not MISSING:values[name]=defaults[index]
        else:raise ValueError('original warm missing constructor')
    return _construct_g_record(_LAYOUTS[kind],values)


def _read(value,name):
    return _read_g_fields(value,_LAYOUTS[type(value)])[name]


def _write(value,name,item):
    from types import MemberDescriptorType
    layout=_LAYOUTS[type(value)];_read_g_fields(value,layout)
    MemberDescriptorType.__set__(layout[4][layout[1].index(name)],value,item)


def _owner_stop(error):
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    return not isinstance(error,Exception) or isinstance(error,(LLMBudgetExceededError,LLMCallAdmissionRefused))


def _sdk_code():
    from core.llm.client import _original_native_structured_generation_code
    return _original_native_structured_generation_code()


def _actual_sdk_caller(client):
    from core.llm.client import LLMClient
    if type(client)is not LLMClient or sys._getframe(2).f_code is not _SDK_CODE:
        raise ValueError('warm cache hook not original SDK')
    if LLMClient.generate_structured.__code__ is not _SDK_CODE:
        raise ValueError('warm cache SDK producer changed')


def _cache_slot(client,key):
    if type(key)is not str or len(key)!=64 or any(c not in '0123456789abcdef' for c in key):
        raise ValueError('warm cache closed key')
    return Path(client.config.cache_dir).resolve(), 'structured-'+key+'.json'


def _unique_names(pairs):
    """Refuse a name that stands twice: the signature covers only the last one."""
    value=dict(pairs)
    if len(value)!=len(pairs):raise ValueError('name stands twice in a stored record')
    return value


def _read_owned(root,relative,cap):
    from core.source import open_regular_beneath
    stream=open_regular_beneath(root,relative,'rb')
    if stream is None:return None
    primary=None
    try:
        before=os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid()
                or before.st_nlink!=1 or stat.S_IMODE(before.st_mode)!=0o600
                or not 0<before.st_size<=cap):return None
        raw=stream.read(cap+1);after=os.fstat(stream.fileno())
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if len(raw)!=before.st_size or stamp(before)!=stamp(after):return None
        from core.json.bounded import loads_bounded
        value=loads_bounded(raw,max_bytes=cap)
        try:json.loads(raw,object_pairs_hook=_unique_names)
        except ValueError:return None
        return _g_clone_data(value) if type(value)is dict else None
    except BaseException as error:
        primary=error;raise
    finally:
        try:stream.close()
        except BaseException as error:
            if primary is None or (_owner_stop(error) and not _owner_stop(primary)):raise
            try:BaseException.add_note(primary,'warm cache owned reader close failed')
            except BaseException:pass


def _cache_payload(client,key):
    from core.llm import cache_integrity
    root,relative=_cache_slot(client,key)
    value=_read_owned(root,relative,2*1024*1024)
    if (value is None or not cache_integrity.verify_entry(Path(relative).stem,value)
            or client._is_entry_stale(value)):
        return None
    return root,value


def _response_fields(response):
    from core.llm.providers import StructuredResponse
    if type(response)is not StructuredResponse:raise ValueError('warm original response type')
    return _read_g_fields(response,_RESPONSE_LAYOUT)


def _cache_semantics(data):
    return {name:data.get(name)for name in ('result','raw','model','provider','tokens_used')}


def original_uncached_cache_written(client,key,response):
    """DATA-only cache-write association from actual original SDK return path."""
    _actual_sdk_caller(client)
    from . import ordinary_primary_native as native
    capture=native._selected()
    if capture is None or not native._producer_current(capture) or not native._no_other_family():return
    values=_response_fields(response)
    if values['cached'] is not False or values['usage_reported'] is not True:return
    original_pin=_g_builtin_pin(values)
    original_result=values['result']
    payload=_cache_payload(client,key)
    if payload is None:return
    root,data=payload
    expected={'result':values['result'],'raw':values['raw'],'model':values['model'],
              'provider':values['provider'],'tokens_used':values['tokens_used']}
    if (_g_builtin_pin(_cache_semantics(data))!=_g_builtin_pin(expected)
            or _response_fields(response)['result']is not original_result
            or _g_builtin_pin(_response_fields(response))!=original_pin):return
    value=_new(_CacheWrite,client,response,key,hashlib.sha256(_canonical(data)).hexdigest(),
        _g_builtin_pin(data),root,values['model'],values['provider'])
    proof=(ref(value),ref(client),ref(response),key,value.payload_sha256,value.payload_pin,
           str(root),value.model,value.provider)
    # Actual capture owns scoped DATA; global map never owns the response graph.
    capture.state.material_pins.append(value)
    with _LOCK:_identity_set(_WRITES,response,proof)


from core.llm.providers import StructuredResponse as _StructuredResponse
_RESPONSE_NAMES=('result','raw','cost','tokens_used','model','provider','duration','cached',
    'input_tokens','output_tokens','cache_read_tokens','cache_write_tokens','resolved_model','usage_reported')
_RESPONSE_LAYOUT=_capture_g_layout(_StructuredResponse,_RESPONSE_NAMES)
_SDK_CODE=_sdk_code()


def _publication():
    from . import ordinary_primary_publication
    return ordinary_primary_publication


#: A machine under heavy load gets this long to read the settings and files of a
#: review, but never more than the audit has left.
_SETTINGS_SECONDS=120
#: An answer that is in use already gets longer. Its check costs nothing, so it
#: does not end with the time of the audit either: that would lose the review.
_ACCEPTED_SECONDS=600


class _SettingsNotRead(TimeoutError):
    """The settings of a review could not be read in time, so nothing was compared."""
    audit_ended=False


def stored_answer_not_compared(error):
    """Whether *error* goes back to a comparison that did not end in time.

    A stored answer is compared again while its review is recorded. The end of
    the audit's own time does not count: it says nothing about the machine.
    """
    seen=[]  # type: list[BaseException]
    while error is not None and error not in seen and len(seen)<16:
        if isinstance(error,_SettingsNotRead):return not error.audit_ended
        seen.append(error)
        error=error.__cause__ or error.__context__
    return False


#: Whether the review that this thread records could not be compared in time. The
#: journal writer reports each failure as "not written", without its reason.
_RECORDING_TOO_SLOW=ContextVar('ordinary_recording_too_slow',default=False)  # type: ContextVar[bool]


def note_recording_failure(error):
    """Keep the reason if *error* is a comparison that did not end in time."""
    too_slow=stored_answer_not_compared(error)
    if too_slow:_RECORDING_TOO_SLOW.set(True)
    return too_slow


def take_recording_too_slow():
    """Whether such a failure was noted since the last call."""
    noted=_RECORDING_TOO_SLOW.get()
    _RECORDING_TOO_SLOW.set(False)
    return noted


def _configuration(receipt,accepted=False):
    """Original normal implementation/options/target identity, no run identity."""
    from .knowledge_resume_normal import current_live_normal_fingerprint_context
    from time import monotonic
    deadline=(monotonic()+_ACCEPTED_SECONDS if accepted
        else min(receipt.runtime.deadline,monotonic()+_SETTINGS_SECONDS))
    try:
        value=current_live_normal_fingerprint_context(receipt.runtime,receipt.config,
            files=(receipt.source.file,),deadline_monotonic=deadline)
    except ValueError as error:
        if monotonic()<deadline:raise
        unread=_SettingsNotRead('the settings of a review could not be read in time')
        unread.audit_ended=not accepted and monotonic()>=receipt.runtime.deadline
        raise unread from error
    return _g_clone_data(value)


def _write_original_link(root,relative,payload):
    from core.json import save_json
    # The actual cache writer owns this directory. No preexisting symlink,
    # foreign owner, permissive directory or multiply linked file is accepted.
    directory=root/'ordinary-g-links'
    try:directory.mkdir(mode=0o700)
    except FileExistsError:pass
    info=directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700):
        raise ValueError('warm cache link directory not privately owned')
    path=directory/relative
    try:before=path.lstat()
    except FileNotFoundError:before=None
    if before is not None:
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid()
                or before.st_nlink!=1 or stat.S_IMODE(before.st_mode)!=0o600):
            raise ValueError('warm cache link file not privately owned')
    save_json(path,payload,mode=0o600)


def _actual_native_link_contributors(ticket):
    """Original fresh contributors, including privately sealed earlier passes.

    No old native owner is revived: superseded passes qualify ONLY as private
    original G sealed DATA with current bytes and original consumed raw receipts.
    This reader can create past-cache linkage, never a new SDK/member grant.
    """
    g=_publication()
    from . import ordinary_primary_native as native
    from . import ordinary_generation_transition as generation
    candidates=[];current=ticket;seen=set()
    for _ in range(16):
        if id(current)in seen:raise ValueError('warm original generation cycle')
        seen.add(id(current))
        if g._g_read(current,'failure')is not None:break
        evidence=g._g_read(current,'evidence');receipt=g._g_read(current,'receipt')
        incoming=g._g_read(current,'native')
        if g._g_read(current,'past')is None:
            if not native._evidence_issued(evidence,receipt,incoming):
                raise ValueError('warm original cache contributor not issued native DATA')
            capture=evidence.capture
            if (native._refused(capture)or not native._raw_current(capture)
                    or not native._produced_current(capture,incoming)
                    or not native._annotation_original(capture,evidence.annotation)):
                raise ValueError('warm original native contributor changed')
            candidates.append((current,receipt,evidence))
        projection=g._g_read(current,'generation_projection')
        if projection is None:break
        # This uses the EXISTING generation's registered sealed-DATA proof;
        # no new public DTO or current-owner waiver is admitted by this reader.
        record=generation._record_field(projection,'generation')
        sealed=generation._record_field(record,'predecessor')
        if not generation.sealed_data_current(sealed,physical=True):
            raise ValueError('warm original earlier native source DATA unavailable')
        current=generation._record_field(sealed,'ticket')
    else:raise ValueError('warm original generation bound')
    return tuple(candidates)


_NOT_KEPT=WeakKeyDictionary()  # type: WeakKeyDictionary[object, bool]


def say_answer_not_kept(client,error):
    """Tell the user once in an audit that a later one may have to pay again."""
    if client is None:return
    with _LOCK:
        if client in _NOT_KEPT:return
        _NOT_KEPT[client]=True
    if isinstance(error,str):reason=error
    elif isinstance(error,TimeoutError) or 'deadline' in str(error):reason='a time limit passed first'
    else:reason=f'internal check failed: {type(error).__name__}'
    logging.getLogger(__name__).warning(
        "The model answer to at least one review could not be kept for later audits (%s). "
        "The reviews of this audit are not affected. A later audit asks the model again, at "
        "normal cost and at most once for each question, if it has to review the function.",
        reason)


def _same_function(row,origin):
    return (row.get('file'),row.get('function'),row.get('line_start'))==(
        origin.file,origin.function,origin.line_start)


def original_cache_commit_link(ticket,committed):
    """Actual acknowledged G append joins real native writes to final commit."""
    g=_publication()
    if sys._getframe(1).f_code is not _PUB_CODE:
        raise ValueError('warm link not original G append')
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    if _PANEL_LOOKUP_BINDING[2]('original_panel_ticket')(ticket):return  # No scalar warm-cache authority.
    if g._g_read(ticket,'failure')is not None or g._g_read(ticket,'stage')!='acknowledged':return
    outcome=g._g_read(ticket,'outcome')
    if g.require_original_completion_or_publication(outcome)is not committed:
        raise ValueError('warm link final G acknowledgement changed')
    origin_root,descriptor,raw,artifact=g.original_commit_payload(committed)
    admitted=committed_snapshot(raw,out_dir=origin_root)
    if admitted is None:raise ValueError('warm link parent G artifact unavailable')
    contributors=_actual_native_link_contributors(ticket)
    from . import ordinary_primary_native as native
    from core.llm import cache_integrity
    for current,receipt,evidence in contributors:
        rows=native._joined(evidence.capture)
        if len(rows)!=1:continue
        response=rows[0][0]()
        with _LOCK:proof=_identity_get(_WRITES,response)
        if type(proof)is not tuple or len(proof)!=9:continue
        value=proof[0]()
        if type(value)is not _CacheWrite:continue
        fields=_read_g_fields(value,_LAYOUTS[_CacheWrite])
        if (proof[1]()is not fields['client']or proof[2]()is not response
                or fields['response']is not response or proof[3]!=fields['key']
                or proof[4]!=fields['payload_sha256']or proof[5]!=fields['payload_pin']
                or proof[6]!=str(fields['slot_root'])or proof[7]!=fields['model']or proof[8]!=fields['provider']):
            raise ValueError('warm original cache write association changed')
        payload=_cache_payload(fields['client'],fields['key'])
        if payload is None:continue
        root,data=payload
        if (root!=fields['slot_root']or _g_builtin_pin(data)!=fields['payload_pin']
                or hashlib.sha256(_canonical(data)).hexdigest()!=fields['payload_sha256']):continue
        if not _same_function(admitted,receipt.origin):
            raise ValueError('the review names another function')
        source=receipt.source.source_identity
        link={'version':1,'role':_LINK_ROLE,'cache_key':fields['key'],
            'cache_payload_sha256':fields['payload_sha256'],'model':fields['model'],'provider':fields['provider'],
            'origin_run':str(origin_root),'origin_row':admitted,
            'target_root':str(receipt.source.root),'file':receipt.source.file,
            'source_sha256':source.sha256,'source_version':list(source.version),
            'configuration':_configuration(receipt)}
        # Repeat the original private generation chain after all physical cache
        # and config callbacks; no old model DATA is rebound as fresh native.
        if (not any(candidate is current and original is receipt and issued is evidence
                    for candidate,original,issued in _actual_native_link_contributors(ticket))
                or g.require_original_completion_or_publication(outcome)is not committed):
            raise ValueError('warm original cache contributor changed before link')
        stamped=cache_integrity.stamp('ordinary-g-link-'+fields['key'],link)
        with _link_turn(root) as turn:
            if not turn:say_answer_not_kept(fields['client'],'another audit was writing')
            present=_cache_payload(fields['client'],fields['key']) if turn else None
            if (present is None or hashlib.sha256(_canonical(present[1])).hexdigest()
                    !=fields['payload_sha256']):continue  # Another audit stored its answer.
            _write_original_link(root,fields['key']+'.json',stamped)
            loaded=_read_owned(root,'ordinary-g-links/'+fields['key']+'.json',_MAX_LINK)
        if loaded is None or _g_builtin_pin(loaded)!=_g_builtin_pin(stamped):
            raise ValueError('warm cache link readback uncertain')


_LINK_KEYS=frozenset(('version','role','cache_key','cache_payload_sha256','model','provider',
    'origin_run','origin_row','target_root','file','source_sha256','source_version','configuration'))


def _link_directory(root):
    """RAPTOR's own private link folder, or ``None`` when there is none yet."""
    directory=root/'ordinary-g-links'
    try:info=directory.lstat()
    except FileNotFoundError:return None
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid()
            or stat.S_IMODE(info.st_mode)!=0o700):
        raise ValueError('warm cache link directory not privately owned')
    return directory


#: The stored answer may be used.
_LINK_VALID='valid'
#: No finished review belongs to the stored answer: the model is asked again.
_LINK_MISSING='missing'
#: The finished review was made by another RAPTOR version or with other
#: settings: the model is asked again.
_LINK_OTHER_SETTINGS='other_settings'
#: The file had other content at the finished review: the model is asked again.
_LINK_OTHER_CONTENT='other_content'
#: The audit with the finished review was deleted: the model is asked again.
_REVIEW_GONE='review_gone'
#: Refusals, as named in the report. The model is not asked.
_ANSWER_ALTERED='stored_answer_altered'
_ANSWER_UNFINISHED='stored_answer_unfinished'
_ANSWER_NOT_COMPARED='stored_answer_not_compared'
#: With these states the model is asked again at normal cost.
_ASK_AGAIN=frozenset((_LINK_MISSING,_LINK_OTHER_SETTINGS,_LINK_OTHER_CONTENT,_REVIEW_GONE))


def _path_is_gone(path):
    """Whether *path* or a folder above it does not exist.

    A symbolic link without its target is not "gone": it may have replaced a folder.
    """
    current=Path(path.anchor)
    for part in path.parts[1:]:
        current=current/part
        try:info=current.lstat()
        except FileNotFoundError:return True
        except OSError:return False
        if stat.S_ISLNK(info.st_mode):
            try:current.stat()
            except OSError:return False
    return False


def _review_is_gone(body):
    """Whether the finished review of a signed link was deleted, as a clean-up does.

    A review can rest on reviews of earlier audits, so one missing record is
    enough. Every record that still exists must be genuine; otherwise the
    review counts as altered.
    """
    from core.coverage import journal_mac
    from core.coverage.ordinary_commit import _artifact_relative,_read_artifact,descriptor
    value=descriptor(body['origin_row'])
    if value is None:return False
    remaining,gone=[(value,Path(body['origin_run']))],False
    for _ in range(32):
        if not remaining:return gone
        value,run=remaining.pop()
        if not run.is_absolute() or value['run_binding']!=str(run):return False
        if _path_is_gone(run/_artifact_relative(value)):gone=True
        else:
            try:
                record=_read_artifact(run,value)
                if (record is None or record.get('commit_id')!=value['commit_id']
                        or record.get('run_binding')!=str(run)
                        or record.get('descriptor_sha256')!=hashlib.sha256(_canonical(value)).hexdigest()
                        or not journal_mac.verify_ordinary_commit(record,record.get('integrity'),str(run))):
                    return False
            except (OSError,ValueError,RecursionError):return False
        earlier=[value['predecessor_commit']]
        while earlier:
            one=earlier.pop()
            if one is None:continue
            if 'parents' in one:earlier.extend(one['parents'])
            else:remaining.append((one['descriptor'],Path(one.get('origin_run',run))))
    return False


def _link_state(client,key,receipt,accepted=False):
    """``_link_state_now``, again if another audit wrote the link in the meantime."""
    root,_relative=_cache_slot(client,key)
    for _ in range(3):
        before=_link_bytes(root,key)
        state=_link_state_now(client,key,receipt,accepted)
        if state[0]!=_ANSWER_ALTERED or _link_bytes(root,key)==before:break
    return state


def _link_state_now(client,key,receipt,accepted):
    """Tell whether the stored answer of *key* belongs to a finished review.

    Returns ``(state, link)``; the link is given for a valid one only. "Missing"
    means that the file does not exist. "Other content" and "other settings" need
    a signed link to this question, this stored answer and this file. What cannot
    be told for certain counts as altered.
    """
    from core.llm import cache_integrity
    root,_relative=_cache_slot(client,key)
    try:directory=_link_directory(root)
    except ValueError:return _ANSWER_ALTERED,None
    if directory is None:return _LINK_MISSING,None
    try:(directory/(key+'.json')).lstat()
    except FileNotFoundError:return _LINK_MISSING,None
    try:stamped=_read_owned(root,'ordinary-g-links/'+key+'.json',_MAX_LINK)
    except (OSError,ValueError,RecursionError):return _ANSWER_ALTERED,None
    if stamped is None or not cache_integrity.verify_entry('ordinary-g-link-'+key,stamped):
        return _ANSWER_ALTERED,None
    # Integrity token is transport metadata, excluded from closed semantic keys.
    body={name:value for name,value in stamped.items() if name!='integrity'}
    if (frozenset(body)!=_LINK_KEYS or body.get('version')!=1 or type(body.get('version'))is not int
            or body.get('role')!=_LINK_ROLE or body.get('cache_key')!=key
            or body.get('target_root')!=str(receipt.source.root) or body.get('file')!=receipt.source.file
            or type(body.get('origin_row'))is not dict
            or not _same_function(body['origin_row'],receipt.origin)):
        return _ANSWER_ALTERED,None
    payload=_cache_payload(client,key)
    if (payload is None
            or hashlib.sha256(_canonical(payload[1])).hexdigest()!=body['cache_payload_sha256']):
        return _ANSWER_ALTERED,None
    # The content decides, as for a verdict taken over from the journal. A file
    # that was saved again without changes keeps its completed answers.
    if body['source_sha256']!=receipt.source.source_identity.sha256:
        return _LINK_OTHER_CONTENT,None
    configuration=_configuration(receipt,accepted)
    if _g_builtin_pin(body['configuration'])!=_g_builtin_pin(configuration):
        # The signature over the whole record was verified above. Another version
        # of RAPTOR can know more or fewer settings than this one.
        if type(body['configuration'])is not dict:return _ANSWER_ALTERED,None
        return _LINK_OTHER_SETTINGS,None
    row=committed_snapshot(body['origin_row'],out_dir=body['origin_run'])
    if row is None:return (_REVIEW_GONE if _review_is_gone(body)else _ANSWER_ALTERED),None
    body['origin_row']=row
    return _LINK_VALID,body


def _link_state_in_time(client,key,receipt):
    """``_link_state`` before a model call; without a result nothing is used or paid."""
    try:return _link_state(client,key,receipt)
    except _SettingsNotRead as error:
        from time import monotonic
        from .knowledge_calls import KnowledgeCallRefused
        raise KnowledgeCallRefused(
            'deadline' if monotonic()>=receipt.runtime.deadline else _ANSWER_NOT_COMPARED) from error


#: The questions that each client got an answer to, so that this rule does not
#: ask one twice in an audit. Several passes each get an answer of their own.
_ANSWERED=WeakKeyDictionary()  # type: WeakKeyDictionary[object, set[tuple[object, ...]]]


def _answer_must_be_publishable():
    """Whether only an answer with a finished or a running review is of use."""
    from .original_panel_handoff import _WORKER
    if _WORKER.get()is not None:return True
    g=_publication()
    epoch=g._epoch()
    return epoch is not None and bool(g._g_read(epoch,'required'))


def _question(receipt,key):
    from .original_panel_handoff import _WORKER
    return (key,) if _WORKER.get()is None else (key,receipt.origin.pass_id)


def _review_receipt():
    """The input of the running function review, if its answer must be publishable."""
    from . import ordinary_primary_native as native
    value=_CAPTURE.get()
    if value is None or not native._no_other_family():return None
    receipt=_read(value,'receipt')
    source=native._selected()
    if source is None or source.receipt is not receipt or not native._producer_current(source):return None
    return receipt if _answer_must_be_publishable() else None


def original_question_key(client,key):
    """The key of a question about a function: each project folder has its own.

    Two copies of a project ask the same questions. Neither may use the answers
    of the other as its review, nor replace them.
    """
    _actual_sdk_caller(client)
    receipt=_review_receipt()
    if receipt is None or client is not receipt.client:return key
    return hashlib.sha256(_canonical(['review-in-folder-v1',key,str(receipt.source.root)])).hexdigest()


def original_question_must_be_asked(client,key):
    """Whether the model is asked although the client holds an answer.

    The call takes the usual way, with reservation, limits and cost record.
    """
    _actual_sdk_caller(client)
    receipt=_review_receipt()
    if receipt is None or client is not receipt.client:return False
    with _LOCK:answered=_question(receipt,key)in _ANSWERED.get(client,())
    if answered:return False
    state=_link_state_in_time(client,key,receipt)[0]
    if state not in _ASK_AGAIN:return False
    _say_asked_again(client,state)
    return True


#: The reasons that each client has already told the user.
_SAID_ASKED_AGAIN=WeakKeyDictionary()  # type: WeakKeyDictionary[object, set[str]]
_WHY_ASKED_AGAIN={
    _LINK_MISSING:'no finished review belongs to the stored answer',
    _LINK_OTHER_SETTINGS:'the stored answer was made with other settings or another RAPTOR version',
    _LINK_OTHER_CONTENT:'the file had other content when the stored answer was made',
    _REVIEW_GONE:'the audit with the finished review was deleted'}


def _say_asked_again(client,state):
    """Tell the user once in an audit, for each reason, why a question costs again."""
    with _LOCK:
        said=_SAID_ASKED_AGAIN.setdefault(client,set())
        if state in said:return
        said.add(state)
    logging.getLogger(__name__).warning(
        "RAPTOR asks the model again for at least one review, at normal cost and within the "
        "limits of the audit: %s.",_WHY_ASKED_AGAIN[state])


@contextmanager
def _link_turn(root):
    """One process or thread at a time changes answers and links; yields success.

    The wait is short and gives up: nothing is lost if an answer or a link is
    not stored, and a caller may hold locks that the other side needs.
    """
    import fcntl
    from time import monotonic,sleep
    directory=root/'ordinary-g-links'
    try:directory.mkdir(mode=0o700)
    except FileExistsError:pass
    if _link_directory(root)is None:raise ValueError('warm cache link directory not privately owned')
    handle=os.open(directory/'.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        limit=monotonic()+5
        while True:
            try:fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                if monotonic()>=limit:
                    yield False
                    return
                sleep(0.01)
            else:break
        yield True
    finally:os.close(handle)  # This also ends the lock.


def _link_bytes(root,key):
    """The present content of the link, only to notice a change."""
    try:return (root/'ordinary-g-links'/(key+'.json')).read_bytes()  # raw-open: RAPTOR's own small cache link, only compared
    except OSError:return None


def original_answer_stored(client,key,response):
    """Store the new answer of a question about a function, if it may be stored.

    The old link goes first: after an interruption, a new answer must not stand
    beside it. If another audit has finished its review of the same question in
    the meantime, its answer and its link stay. Returns ``False`` outside of a
    review; the client then stores its answer itself.
    """
    _actual_sdk_caller(client)
    receipt=_review_receipt()
    if receipt is None or client is not receipt.client:return False
    with _LOCK:_ANSWERED.setdefault(client,set()).add(_question(receipt,key))
    if not client.config.enable_caching:return True
    root,_relative=_cache_slot(client,key)
    for _ in range(3):
        seen=_link_bytes(root,key)
        # This takes locks of the audit, so it stays outside of the turn.
        if seen is not None and _link_state(client,key,receipt)[0]==_LINK_VALID:return True
        with _link_turn(root) as turn:
            if not turn:
                say_answer_not_kept(client,'another audit was writing')
                return True
            if _link_bytes(root,key)!=seen:continue
            if seen is not None:(root/'ordinary-g-links'/(key+'.json')).unlink()
            client._save_structured_to_cache(key,response)
            return True
    return True


_PUB_CODE=_publication().append_original_ordinary_publication.__code__


_CAPTURES={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]


def _replay_proof(value):
    if value is None:return None
    fields=_read_g_fields(value,_LAYOUTS[_Replay])
    return (tuple(id(fields[name]) for name in ('capture','client','response','result')),
        fields['key'],fields['result_pin'],fields['response_pin'],fields['link_pin'],
        _g_builtin_pin(fields['link']),_g_builtin_pin(fields['result']),
        _g_builtin_pin({name:item for name,item in _response_fields(fields['response']).items() if name!='result'}),
        id(_response_fields(fields['response'])['result']))


def _annotation_proof(value):
    if value is None:return None
    fields=_read_g_fields(value,_LAYOUTS[_Annotation])
    return (id(fields['capture']),id(fields['outcome']),id(fields['incoming']),
        fields['incoming_pin'],fields['model_pin'],id(fields['observation']),id(fields['history']),fields['finished'])


def _capture_state(value):
    data=_read_g_fields(value,_LAYOUTS[_Capture])
    return (tuple(id(data[name])for name in ('receipt','replay','normalizing','normalized','outcome','annotated')),
            data['active'],data['issued'],data['failed'],
            _replay_proof(data['replay']),
            _annotation_proof(data['annotated']),
            _publication()._state_proof(data['material'],None,'warm-capture'),
            (_publication()._pin_tree(data['normalizing'][1]) if data['normalizing'] is not None else None))


def _set_capture(value,**changes):
    if sys._getframe(1).f_code not in _CAPTURE_CODES:
        raise ValueError('warm capture transition not original producer')
    old=_identity_get(_CAPTURES,value)
    if old is not None and _capture_state(value)!=old:
        raise ValueError('warm capture changed before original transition')
    for name,item in changes.items():
        if name not in ('active','replay','normalizing','normalized','outcome','annotated','material','issued','failed'):
            raise ValueError('warm capture unknown transition')
        _write(value,name,item)
    _identity_set(_CAPTURES,value,_capture_state(value))


def _capture_current(value,*,physical=False):
    if type(value)is not _Capture or _read(value,'failed')is not False:return False
    original=_identity_get(_CAPTURES,value)
    if original is None or _capture_state(value)!=original:return False
    receipt=_read(value,'receipt')
    from .primary_review_input import original_published_input_identity_current
    if not original_published_input_identity_current(receipt,receipt.context):return False
    if not physical:return True
    from .refutation_source import capture_source_identity
    measured=capture_source_identity(receipt.source.root,receipt.source.file)
    original_source=_read_g_fields(receipt.source.source_identity,_SOURCE_LAYOUT)
    current_source=_read_g_fields(measured,_SOURCE_LAYOUT) if measured is not None else None
    if (Path(receipt.config.target_path).resolve()!=receipt.source.root
            or current_source is None or _g_builtin_pin(current_source)!=_g_builtin_pin(original_source)
            or receipt.constructor_context is not None and not receipt.constructor_context.current(
                receipt.context,receipt.source.root)):
        return False
    return _capture_current(value)


@contextmanager
def original_warm_capture(receipt):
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
        token=_CAPTURE.set(None)
        try:yield None
        finally:_CAPTURE.reset(token)
        return  # INITIAL raw binary has no warm replay issuer.
    from . import primary_review_input as primary
    if sys._getframe(2).f_code is not primary.primary_input_scope.__wrapped__.__code__:
        raise ValueError('warm scope not original primary scope')
    value=_new(_Capture,receipt)
    _set_capture(value)
    # Scoped original receipt custody; no global response/runtime graph.
    receipt.deliveries.warm_capture=value
    token=_CAPTURE.set(value)
    primary_error=None
    try:yield value
    except BaseException as error:
        primary_error=error;raise
    finally:
        try:
            _set_capture(value,active=False)
        except BaseException as error:
            if primary_error is None or (_owner_stop(error)and not _owner_stop(primary_error)):raise
            try:BaseException.add_note(primary_error,'warm capture retirement failed')
            except BaseException:pass
        finally:_CAPTURE.reset(token)


def original_cached_structured_return(client,key,response):
    """Actual authenticated SDK cache branch; no provider attempt is inferred."""
    _actual_sdk_caller(client)
    value=_CAPTURE.get()
    if value is None:return
    receipt=_read(value,'receipt')
    from . import ordinary_primary_native as native
    source=native._selected()
    if (source is None or not native._producer_current(source) or source.receipt is not receipt
            or not native._no_other_family() or not _capture_current(value,physical=True)):
        raise ValueError('warm cached return original source producer unavailable')
    fields=_response_fields(response)
    if (fields['cached']is not True or fields['cost']!=0.0 or fields['tokens_used']!=0
            or client is not receipt.client or type(fields['result'])is not dict):
        raise ValueError('warm cached return has nonzero or foreign metadata')
    original_pin=_g_builtin_pin(fields)
    original_result=fields['result']
    original_result_pin=_g_builtin_pin(original_result)
    state,link=_link_state_in_time(client,key,receipt)
    if link is None:
        # A stored answer without its finished review stays DATA: no receipt and
        # no link is made from it. Where the review must be published, say so
        # here, because the answer would be refused later without its reason.
        if _answer_must_be_publishable():
            from .knowledge_calls import KnowledgeCallRefused
            raise KnowledgeCallRefused(
                _ANSWER_UNFINISHED if state in _ASK_AGAIN else state)
        return
    if (fields['model']!=link['model'] or fields['provider']!=link['provider']):
        raise ValueError('warm serving identity differs from original link')
    expected=_cache_payload(client,key)
    if expected is None or _g_builtin_pin(_cache_semantics(expected[1]))!=_g_builtin_pin({
            'result':fields['result'],'raw':fields['raw'],'model':fields['model'],
            'provider':fields['provider'],'tokens_used':expected[1]['tokens_used']}):
        raise ValueError('warm returned cache DATA differs from authenticated payload')
    if (_response_fields(response)['result']is not original_result
            or _g_builtin_pin(_response_fields(response))!=original_pin):
        raise ValueError('warm cached response changed during physical authentication')
    replay=_new(_Replay,value,client,response,key,original_result,original_result_pin,
        _g_builtin_pin({k:v for k,v in fields.items()if k!='result'}),link,_g_builtin_pin(link))
    # Response/result remain scoped on actual receipt capture. Registry is weak.
    _set_capture(value,replay=replay)
    with _LOCK:_identity_set(_REPLAYS,replay,(ref(value),ref(response),id(fields['result']),
        replay.result_pin,replay.response_pin,replay.link_pin))


def _review_caller():
    from . import ordinary_primary_native as native
    capture=native._selected()
    if capture is None or not native._producer_current(capture):
        raise ValueError('warm normalization not actual original review producer')
    producer=native._PRODUCER.get()
    frame=sys._getframe(2)
    if (frame.f_code is not producer.original.__code__
            or frame.f_globals is not producer.original.__globals__
            or frame.f_locals.get('ctx')is not producer.context
            or frame.f_locals.get('config')is not producer.config):
        raise ValueError('warm normalization not original review occurrence')
    return capture


def original_warm_normalizing(raw):
    value=_CAPTURE.get()
    if value is None or _read(value,'replay') is None:return False
    _review_caller()
    replay=_read(value,'replay')
    if raw is not _read(replay,'result') or _g_builtin_pin(raw)!=_read(replay,'result_pin'):
        raise ValueError('warm raw result replaced before normalization')
    original=_ORIGINAL_MODEL_NORMALIZERS()
    expected=original[1](original[0](_g_clone_data(raw)))
    _set_capture(value,normalizing=(raw,_g_builtin_pin(expected)))
    return True


def original_warm_normalized(result):
    value=_CAPTURE.get()
    if value is None or _read(value,'replay') is None:return
    _review_caller()
    normalizing=_read(value,'normalizing')
    _ORIGINAL_MODEL_NORMALIZERS()
    if (type(normalizing)is not tuple or len(normalizing)!=2
            or _g_builtin_pin(result)!=normalizing[1]):
        raise ValueError('warm normalized result not original permitted transition')
    _set_capture(value,normalized=result)


def record_original_warm_outcome(ctx,config,result,outcome):
    value=_CAPTURE.get()
    if value is None or _read(value,'replay')is None:return False
    _ORIGINAL_MODEL_NORMALIZERS()
    _review_caller()
    receipt=_read(value,'receipt')
    g=_publication()
    if (ctx is not receipt.context or config is not receipt.config or result is not _read(value,'normalized')
            or g._g_read(outcome,'review_result')is not result or g._g_read(outcome,'cost_usd')!=0.0
            or g._g_read(outcome,'tokens_in')!=0 or g._g_read(outcome,'tokens_out')!=0
            or g._g_read(outcome,'model')!=_read(_read(value,'replay'),'link')['model']):
        raise ValueError('warm outcome not actual original cache transition')
    g=_publication()
    material=g._material(outcome)
    _set_capture(value,outcome=outcome,material=material)
    with _LOCK:_identity_set(_OUTCOMES,outcome,(ref(value),g._state_proof(material,None,'warm-outcome')))
    return True


@dataclass(eq=False,slots=True,weakref_slot=True)
class _Annotation:
    capture: object
    outcome: object
    incoming: object
    incoming_pin: tuple
    model_pin: tuple
    observation: object
    history: object=None
    finished: bool=False


@dataclass(frozen=True,eq=False,slots=True,weakref_slot=True)
class _WarmEvidence:
    capture: object
    receipt: object
    outcome: object
    material: object
    link: object
    _pin: object=None


for _kind in (_Annotation,_WarmEvidence):
    _LAYOUTS[_kind]=_capture_g_layout(_kind,tuple(field.name for field in fields(_kind)))
    _DEFAULTS[_kind]=tuple(field.default for field in fields(_kind))
_EVIDENCE={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]


def _annotation_model_pin(outcome):
    g=_publication()
    values=g._material_values(outcome)
    result=values.get('review_result')
    if type(result)is not dict:raise ValueError('warm annotation model result unavailable')
    # The original runtime owns ONLY the new review_claims envelope at this
    # seam. Every model field/body/hypothesis/tool/metadata value remains exact.
    values['review_result']={name:item for name,item in result.items() if name!='review_claims'}
    return (_g_builtin_pin(values),id(g._g_read(outcome,'claim_refutations')),
            id(g._g_read(outcome,'binary_publication_scope')))


def begin_original_warm_annotation(runtime,ctx,config,outcome,origin,attempt_id):
    g=_publication()
    if sys._getframe(1).f_code is not g._RUNTIME_REVIEW_CODE:
        raise ValueError('warm annotation not original runtime')
    record=_identity_get(_OUTCOMES,outcome)
    if record is None:return None
    _ORIGINAL_MODEL_NORMALIZERS()
    value=record[0]()
    if type(value)is not _Capture or not _capture_current(value,physical=True):
        raise ValueError('warm annotation original source unavailable')
    receipt=_read(value,'receipt')
    if (receipt.runtime is not runtime or receipt.config is not config or receipt.context is not ctx
            or receipt.origin is not origin or receipt.owner.attempt_id!=attempt_id
            or _read(value,'outcome') is not outcome or not (g._state_proof(_read(value,'material'),None,'warm-outcome')==record[1]
            and g._same_material(outcome,_read(value,'material')))):
        raise ValueError('warm original annotation occurrence changed')
    observation=runtime._primary_source_observations.get(receipt.owner.occurrence)
    if (type(observation)is not tuple or len(observation)!=3 or observation[0]is not receipt.owner
            or observation[1]is not receipt or observation[2]is not outcome):
        raise ValueError('warm original annotation observation unavailable')
    annotation=_new(_Annotation,value,outcome,g._g_read(outcome,'review_result'),
        _g_builtin_pin(g._g_read(outcome,'review_result')),_annotation_model_pin(outcome),observation)
    _set_capture(value,annotated=annotation)
    return annotation


def finish_original_warm_annotation(runtime,ctx,config,outcome,origin,attempt_id,annotation,history):
    if annotation is None:return
    _ORIGINAL_MODEL_NORMALIZERS()
    g=_publication()
    if sys._getframe(1).f_code is not g._RUNTIME_REVIEW_CODE:
        raise ValueError('warm annotation finish not original runtime')
    value=_read(annotation,'capture');receipt=_read(value,'receipt')
    if (receipt.runtime is not runtime or receipt.config is not config or receipt.context is not ctx
            or receipt.origin is not origin or receipt.owner.attempt_id!=attempt_id
            or _read(value,'annotated') is not annotation or _read(annotation,'finished')
            or _read(annotation,'outcome') is not outcome or g._g_read(outcome,'review_result').get('review_claims') is not history
            or not _capture_current(value,physical=True)):
        raise ValueError('warm annotation finish changed original source')
    if (_annotation_model_pin(outcome)!=_read(annotation,'model_pin')
            or _g_builtin_pin(_read(annotation,'incoming'))!=_read(annotation,'incoming_pin')
            or g._g_read(outcome,'review_result')is _read(annotation,'incoming')
            or runtime._primary_source_observations.get(receipt.owner.occurrence)is not _read(annotation,'observation')):
        raise ValueError('warm annotation changed original model material')
    # Runtime's original begin_review is the authority for the new current
    # input history. No stale native annotation/source scope is copied across.
    if type(history)is not dict or history.get('role')!='review-history-only':
        raise ValueError('warm runtime input history unavailable')
    material=g._material(outcome)
    from .assessment_publication import _RUN_OWNER_LOCK
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        if (_annotation_model_pin(outcome)!=_read(annotation,'model_pin')
                or not g._same_material(outcome,material)
                or _g_builtin_pin(_read(annotation,'incoming'))!=_read(annotation,'incoming_pin')
                or runtime._primary_source_observations.get(receipt.owner.occurrence)is not _read(annotation,'observation')):
            raise ValueError('warm annotation final original correspondence changed')
        if _capture_state(value)!=_identity_get(_CAPTURES,value):
            raise ValueError('warm annotation capture changed before finish')
        _write(annotation,'history',history);_write(annotation,'finished',True)
        _write(value,'material',material)
        _identity_set(_CAPTURES,value,_capture_state(value))
        with _LOCK:_identity_set(_OUTCOMES,outcome,(ref(value),g._state_proof(material,None,'warm-outcome')))


def consume_original_warm_outcome(receipt,outcome):
    g=_publication()
    if sys._getframe(1).f_code is not g.original_derived_outcome.__code__:
        raise ValueError('warm outcome consume not original runtime return')
    record=_identity_get(_OUTCOMES,outcome)
    if record is None:return None
    value=record[0]()
    if (type(value)is not _Capture or _read(value,'receipt') is not receipt
            or _read(value,'issued') or not _capture_current(value,physical=True)
            or _read(value,'outcome') is not outcome or not (g._state_proof(_read(value,'material'),None,'warm-outcome')==record[1]
            and g._same_material(outcome,_read(value,'material')))):
        return None
    annotation=_read(value,'annotated')
    if (type(annotation)is not _Annotation or _read(annotation,'finished')is not True
            or _read(annotation,'history')is not g._g_read(outcome,'review_result').get('review_claims')):
        return None
    link=_read(_read(value,'replay'),'link')
    evidence=_new(_WarmEvidence,value,receipt,outcome,_read(value,'material'),link)
    _set_capture(value,issued=True)
    with _LOCK:_identity_set(_EVIDENCE,evidence,(ref(value),ref(receipt),ref(outcome),
        g._state_proof(_read(value,'material'),None,'warm-evidence'),_g_builtin_pin(link)))
    return evidence


def original_warm_identity_current(evidence,receipt,outcome):
    if type(evidence)is not _WarmEvidence:return False
    values=_read_g_fields(evidence,_LAYOUTS[_WarmEvidence])
    original=_identity_get(_EVIDENCE,evidence)
    if original is None:return False
    g=_publication();value=values['capture']
    return (original[0]()is value and original[1]()is receipt and original[2]()is outcome
        and values['receipt']is receipt and values['outcome']is outcome
        and g._state_proof(values['material'],None,'warm-evidence')==original[3] and _g_builtin_pin(values['link'])==original[4]
        and _capture_current(value) and _read(value,'issued')is True
        and g._same_material(outcome,values['material']))


def _accepted_review_holds(link,receipt):
    """Whether the finished review behind an accepted answer is still the same."""
    if (link['source_sha256']!=receipt.source.source_identity.sha256
            or _g_builtin_pin(link['configuration'])!=_g_builtin_pin(_configuration(receipt,accepted=True))):return False
    row=committed_snapshot(link['origin_row'],out_dir=link['origin_run'])
    return row is not None and _g_builtin_pin(row)==_g_builtin_pin(link['origin_row'])


def original_warm_physical_current(evidence,receipt,outcome):
    if not original_warm_identity_current(evidence,receipt,outcome):return False
    replay=_read(_read(evidence,'capture'),'replay')
    accepted=_read(evidence,'link')
    state,link=_link_state(receipt.client,_read(replay,'key'),receipt,accepted=True)
    current=link is not None and _g_builtin_pin(link)==_g_builtin_pin(accepted)
    if not current and (state==_LINK_VALID or state in _ASK_AGAIN):
        # Another audit of the same files stored its own answer or link. The
        # accepted answer rests on its finished review, not on the place of the link.
        current=_accepted_review_holds(accepted,receipt)
    return (current and _capture_current(_read(evidence,'capture'),physical=True)
        and original_warm_identity_current(evidence,receipt,outcome))


_CAPTURE_CODES=(original_warm_capture.__wrapped__.__code__,original_cached_structured_return.__code__,  # type: ignore[attr-defined]  # contextmanager installs __wrapped__ via functools.wraps.
    original_warm_normalizing.__code__,original_warm_normalized.__code__,record_original_warm_outcome.__code__,
    begin_original_warm_annotation.__code__,finish_original_warm_annotation.__code__,consume_original_warm_outcome.__code__)


def warm_descriptor_packet(ticket):
    """Past-native DATA dependency, zero NEW invoices; never a new wire return."""
    g=_publication()
    past=g._g_read(ticket,'past')
    if past is None or g._g_read(ticket,'failure') is not None or g._g_read(ticket,'postprocessing') is not None:return None
    receipt=g._g_read(ticket,'receipt');native=g._g_read(ticket,'native')
    if not original_warm_physical_current(past,receipt,native):
        raise ValueError('warm descriptor original replay no longer current')
    link=_read(past,'link')
    from core.coverage.ordinary_commit import descriptor,signed_row_sha256
    parent=descriptor(link['origin_row'])
    if parent is None or parent['accounting_complete']is not True:
        raise ValueError('warm descriptor parent accounting unavailable')
    # Capture zero-wire current pass ledger too: no pending/charged attempt may
    # be silently hidden merely because the returned response says cached.
    from .ordinary_generation_transition import _signed_pass_records
    reported,pending=_signed_pass_records(receipt.owner,receipt.config)
    if reported or pending or receipt.owner.occurrence in receipt.runtime._unknown_calls:
        raise ValueError('warm replay current pass has wire or unresolved accounting')
    from .ordinary_generation_transition import descriptor_accounting_packet,descriptor_accounting_fields,disposition_predecessor
    own_dependency={'descriptor':_g_clone_data(parent),'row_sha256':signed_row_sha256(link['origin_row']),
                    'origin_run':link['origin_run']}
    prior_dependency=disposition_predecessor(ticket)
    dependencies=own_dependency if prior_dependency is None else {'parents':[prior_dependency,own_dependency]}
    return (descriptor_accounting_fields(descriptor_accounting_packet(ticket)),
        'actual-original-authenticated-cache-replay',dependencies,parent['native_material'])


def warm_parent_packet(ticket):
    """Actual replay parent after physical validation; raw invoices stay prior DATA."""
    g=_publication();past=g._g_read(ticket,'past')
    if past is None:return None
    receipt=g._g_read(ticket,'receipt')
    if not original_warm_physical_current(past,receipt,g._g_read(ticket,'native')):
        raise ValueError('warm parent source/currentness unavailable')
    link=_read(past,'link')
    from core.coverage.ordinary_commit import descriptor,signed_row_sha256
    parent=descriptor(link['origin_row'])
    if parent is None or parent['accounting_complete']is not True:
        raise ValueError('warm parent accounting incomplete')
    from .ordinary_generation_transition import _signed_pass_records
    reported,pending=_signed_pass_records(receipt.owner,receipt.config)
    if reported or pending or receipt.owner.occurrence in receipt.runtime._unknown_calls:
        raise ValueError('warm pass cannot hide charged/unknown attempt')
    return parent,{'descriptor':_g_clone_data(parent),
        'row_sha256':signed_row_sha256(link['origin_row']),'origin_run':link['origin_run']}


def original_ticket_material_witness(ticket):
    g=_publication();past=g._g_read(ticket,'past')
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    panel = _PANEL_LOOKUP_BINDING[2]('original_panel_material_witness')(ticket)
    if panel is not None:return panel
    if past is None:return g._g_read(ticket,'evidence').material.witness
    from core.coverage.ordinary_commit import descriptor
    parent=descriptor(_read(past,'link')['origin_row'])
    if parent is None:raise ValueError('warm original material witness unavailable')
    return parent['native_material']

#: The last line of this file: the model client asks for it before any use.
LOADED=True
