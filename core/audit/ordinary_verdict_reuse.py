"""Original maintained-fold imports: prior DATA, never fresh native SDK facts.

The original final eligibility occurrence issues a one-use candidate. The
original importer must obtain a durable signed acknowledgement before tally
or exact current-occurrence suppression; failed imports remain review gaps.
"""
from dataclasses import dataclass,fields,MISSING
from pathlib import Path
from threading import RLock
from contextvars import ContextVar
from uuid import uuid4
from weakref import ref
import sys
from core.coverage.ordinary_commit import (
    _capture_g_layout,_read_g_fields,_construct_g_record,_identity_get,_identity_set,
    _g_builtin_pin,_g_clone_data,_raw_snapshot,descriptor,committed_snapshot,
)

_LOCK=RLock()
_CANDIDATES={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
from .refutation_source import SourceIdentity as _SourceIdentity
_SOURCE_LAYOUT=_capture_g_layout(_SourceIdentity,('sha256','version'))


@dataclass(frozen=True,eq=False,slots=True,weakref_slot=True)
class _Candidate:
    original: object
    config: object
    runtime: object
    configuration: tuple
    entry: object
    target: str
    source: object
    key: str
    span: tuple
    eligibility: tuple
    origin_run: str
    entry_pin: tuple
    consumed: bool=False


_NAMES=tuple(field.name for field in fields(_Candidate))
_LAYOUT=_capture_g_layout(_Candidate,_NAMES)


def _fields(value):return _read_g_fields(value,_LAYOUT)


def _fold():
    from . import gaps
    return gaps._verify_entries_fold


_FOLD=_fold()
_FOLD_CODE=_FOLD.__code__
from .orchestrator import _compute_audit_prep as _ORIGINAL_PREP
_PREP_CODE=_ORIGINAL_PREP.__code__


def _configuration(runtime,config,file):
    from .knowledge_resume_normal import current_normal_checkpoint_context
    from time import monotonic
    return _g_builtin_pin(current_normal_checkpoint_context(runtime,config,files=(file,),
        deadline_monotonic=min(runtime.deadline,monotonic()+10)))


def _original_prep_config(frame):
    from . import orchestrator
    from .knowledge_resume_normal import original_normal_runtime
    if orchestrator._compute_audit_prep is not _ORIGINAL_PREP or _ORIGINAL_PREP.__code__ is not _PREP_CODE:
        raise ValueError('ordinary reuse original prep binding changed')
    for _ in range(12):
        frame=frame.f_back
        if frame is None:break
        if frame.f_code is _PREP_CODE and frame.f_globals is _ORIGINAL_PREP.__globals__:
            config=frame.f_locals.get('config')
            if type(config)is not orchestrator.OrchestratorConfig:
                break
            runtime=original_normal_runtime(config)
            if runtime is None:break
            return config,runtime
    raise ValueError('ordinary reuse needs actual original configured prep')


def capture_original_fold_candidate(entry,key,target_path,verified_span,current_model,
                                    recorded_strategies,domain_ctx,current_tools):
    """Only the actual final eligible fold callsite may retain candidate DATA."""
    frame=sys._getframe(1)
    if (frame.f_code is not _FOLD_CODE or _fold()is not _FOLD
            or frame.f_globals is not _FOLD.__globals__
            or frame.f_locals.get('entry')is not entry or frame.f_locals.get('key')!=key
            or frame.f_locals.get('reason')is not None
            or frame.f_locals.get('verified_span')!=verified_span):
        raise ValueError('ordinary reuse not original final eligibility occurrence')
    from core.coverage.ordinary_commit import has_descriptor
    if not has_descriptor(entry):return None
    config,runtime=_original_prep_config(frame)
    raw=_raw_snapshot(entry);parent=descriptor(raw)
    if parent is None or parent['accounting_complete']is not True:
        raise ValueError('ordinary reuse parent accounting unavailable')
    # G entries retain their actual origin run; the original artifact is read
    # directly. A project index pointer is not itself a commit certificate.
    origin=raw.get('run_path')
    if type(origin)is not str or not Path(origin).is_absolute():
        raise ValueError('ordinary reuse original run location unavailable')
    admitted=committed_snapshot(entry,out_dir=origin)
    if admitted is None:raise ValueError('ordinary reuse parent commit unavailable')
    from .refutation_source import capture_source_identity
    target=Path(target_path).resolve()
    source=capture_source_identity(target,raw['file'])
    if source is None or type(verified_span)is not tuple or len(verified_span)!=2:
        raise ValueError('ordinary reuse verified source occurrence unavailable')
    eligibility=_g_builtin_pin({'model':current_model,'strategies':list(recorded_strategies or []),
        'domain':domain_ctx,'tools':sorted(current_tools or ())})
    configuration=_configuration(runtime,config,raw['file'])
    values={'original':ref(entry),'config':ref(config),'runtime':ref(runtime),
        'configuration':configuration,'entry':admitted,'target':str(target),'source':source,'key':key,
        'span':verified_span,'eligibility':eligibility,'origin_run':origin,
        'entry_pin':_g_builtin_pin(_raw_snapshot(admitted)),'consumed':False}
    value=_construct_g_record(_LAYOUT,values)
    source_fields=_read_g_fields(source,_SOURCE_LAYOUT)
    proof=(ref(entry),id(admitted),str(target),source_fields['sha256'],source_fields['version'],key,verified_span,
           eligibility,origin,values['entry_pin'],ref(config),ref(runtime),configuration)
    # Actual original row owns the candidate; global map retains weak pointer
    # and primitive proof only. No global DATA->runtime retention graph.
    object.__getattribute__(entry,'__dict__')['_ordinary_reuse_candidate']=value
    with _LOCK:_identity_set(_CANDIDATES,value,proof)
    return value


def _original_candidate_current(value,entry,config):
    """Physical pre-import currentness; grants neither native return nor ACK."""
    if type(value)is not _Candidate:return False
    data=_fields(value)
    with _LOCK:proof=_identity_get(_CANDIDATES,value)
    if (proof is None or proof[0]()is not entry or type(data['original'])is not ref or data['original']()is not entry
            or id(data['entry'])!=proof[1] or data['target']!=proof[2]
            or data['key']!=proof[5] or data['span']!=proof[6]
            or data['eligibility']!=proof[7] or data['origin_run']!=proof[8]
            or data['entry_pin']!=proof[9] or data['consumed']is not False
            or type(data['config'])is not ref or data['config']()is not config or proof[10]()is not config
            or type(data['runtime'])is not ref or data['runtime']()is not proof[11]()
            or data['configuration']!=proof[12]
            or _g_builtin_pin(_raw_snapshot(data['entry']))!=proof[9]
            or str(Path(config.target_path).resolve())!=data['target']):
        return False
    from .knowledge_resume_normal import original_normal_runtime
    runtime=original_normal_runtime(config)
    if runtime is None or runtime is not proof[11]() or _configuration(runtime,config,_raw_snapshot(data['entry'])['file'])!=proof[12]:
        return False
    source=data['source']
    source_fields=_read_g_fields(source,_SOURCE_LAYOUT)
    if _g_builtin_pin(source_fields)!=_g_builtin_pin({'sha256':proof[3],'version':proof[4]}):return False
    from .refutation_source import capture_source_identity
    current=capture_source_identity(data['target'],_raw_snapshot(data['entry'])['file'])
    if current is None:return False
    current_fields=_read_g_fields(current,_SOURCE_LAYOUT)
    return (_g_builtin_pin(current_fields)==_g_builtin_pin({'sha256':proof[3],'version':proof[4]})
        and committed_snapshot(data['entry'],out_dir=data['origin_run'])is not None)


@dataclass(frozen=True,eq=False,slots=True,weakref_slot=True)
class _Import:
    candidate: object
    config: object
    original_entry: object
    admitted_entry: object
    key: str
    primitive: tuple


_IMPORT_LAYOUT=_capture_g_layout(_Import,tuple(field.name for field in fields(_Import)))
_IMPORTS={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]


def _importer():
    from . import verdict_reuse
    return verdict_reuse.import_reused_verdicts


_ORIGINAL_IMPORTER=_importer()
_IMPORT_CODE=_ORIGINAL_IMPORTER.__code__


def consume_original_fold_candidate(entry,key,config):
    """Burn one actual maintained eligibility candidate at original import.

    This is a processing capability only. It grants no SDK response, source
    facts, completion or journal ACK; the original writer must still join the
    exact output and revalidate its original signed predecessor.
    """
    frame=sys._getframe(1)
    if (frame.f_code is not _IMPORT_CODE or _importer()is not _ORIGINAL_IMPORTER
            or frame.f_globals is not _ORIGINAL_IMPORTER.__globals__
            or frame.f_locals.get('entry')is not entry or frame.f_locals.get('key')!=key
            or frame.f_locals.get('config')is not config):
        raise ValueError('ordinary reuse consume not actual original import')
    value=object.__getattribute__(entry,'__dict__').get('_ordinary_reuse_candidate')
    if not _original_candidate_current(value,entry,config):
        raise ValueError('ordinary reuse final eligibility/source/parent unavailable')
    data=_fields(value)
    admitted=committed_snapshot(data['entry'],out_dir=data['origin_run'])
    if admitted is None or _g_builtin_pin(_raw_snapshot(admitted))!=data['entry_pin']:
        raise ValueError('ordinary reuse final owned parent snapshot unavailable')
    primitive=(data['target'],data['key'],data['span'],data['eligibility'],data['origin_run'],
        data['entry_pin'],data['configuration'])
    capability=_construct_g_record(_IMPORT_LAYOUT,{
        'candidate':value,'config':config,'original_entry':entry,'admitted_entry':admitted,
        'key':key,'primitive':primitive})
    from types import MemberDescriptorType
    with _LOCK:
        current=_fields(value)
        registered=_identity_get(_CANDIDATES,value)
        if (registered is None or registered[0]()is not entry or current['consumed']is not False
                or current['entry']is not data['entry'] or current['configuration']!=data['configuration']
                or _g_builtin_pin(_raw_snapshot(current['entry']))!=data['entry_pin']):
            raise ValueError('ordinary reuse candidate consumption CAS changed')
        MemberDescriptorType.__set__(_LAYOUT[4][_NAMES.index('consumed')],value,True)
        _identity_set(_IMPORTS,capability,(ref(value),ref(config),ref(entry),ref(admitted),primitive))
    return capability


_ACTIVE_IMPORT=ContextVar('actual_maintained_G_import',default=None)
_STATES={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_PENDING={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_COMMITS={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]


@dataclass(eq=False,slots=True,weakref_slot=True)
class _State:
    capability: object
    outcome: object
    material: object
    descriptor: object
    root: object
    gap: object
    phase: str='processed'
    pending: object=None
    committed: object=None
    entry: object=None
    entry_pin: object=None


@dataclass(eq=False,slots=True,weakref_slot=True)
class _PendingImport:
    state: object
    entry: object
    out_dir: object
    write_started: bool=False
    raw: object=None
    digest: object=None


@dataclass(frozen=True,eq=False,slots=True,weakref_slot=True)
class _CommittedImport:
    state: object
    pending: object
    raw: object
    descriptor: object
    root: object
    payload: object


@dataclass(frozen=True,eq=False,slots=True,weakref_slot=True)
class _ImportAcknowledgement:
    state: object
    entry: object
    occurrence: tuple
    row_pin: tuple


_SUPPRESSIONS={}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_TYPES=(_State,_PendingImport,_CommittedImport,_ImportAcknowledgement)
_LAYOUTS={kind:_capture_g_layout(kind,tuple(field.name for field in fields(kind)))for kind in _TYPES}
_DEFAULTS={kind:tuple(field.default for field in fields(kind))for kind in _TYPES}


def _g():
    from . import ordinary_primary_publication
    return ordinary_primary_publication


def _read(value,name):
    return _read_g_fields(value,_LAYOUTS[type(value)])[name]


def _new(kind,**supplied):
    layout=_LAYOUTS[kind];names=layout[1]
    if any(type(key)is not str or key not in names for key in supplied):
        raise ValueError('ordinary import private constructor fields')
    data={name:supplied.get(name,default)for name,default in zip(names,_DEFAULTS[kind])}
    if any(value is MISSING for value in data.values()):
        raise ValueError('ordinary import missing private field')
    return _construct_g_record(layout,data)


def _write(value,name,item):
    from types import MemberDescriptorType
    layout=_LAYOUTS[type(value)];_read_g_fields(value,layout)
    if name not in layout[1]:raise ValueError('ordinary import private field')
    MemberDescriptorType.__set__(layout[4][layout[1].index(name)],value,item)


def _state_proof(state):
    data=_read_g_fields(state,_LAYOUTS[_State]);g=_g()
    return (tuple(id(data[name])for name in ('capability','outcome','material','descriptor','root','gap','pending','committed','entry','entry_pin')),
        data['phase'],g._state_proof(data['material'],data['descriptor'],data['phase']))


def _transition(state,**changes):
    if sys._getframe(1).f_code not in _TRANSITION_CODES:
        raise ValueError('ordinary import transition not original producer')
    old=_identity_get(_STATES,state)
    if old is not None and _state_proof(state)!=old:
        raise ValueError('ordinary import state changed before transition')
    for name,value in changes.items():_write(state,name,value)
    _identity_set(_STATES,state,_state_proof(state))


def original_fold_selected():
    try:
        _original_prep_config(sys._getframe(1))
        return True
    except (ValueError,AttributeError,TypeError):
        return False


def _capability_original(capability):
    if type(capability)is not _Import:return None
    data=_read_g_fields(capability,_IMPORT_LAYOUT)
    original=_identity_get(_IMPORTS,capability)
    if (original is None or original[0]()is not data['candidate'] or original[1]()is not data['config']
            or original[2]()is not data['original_entry'] or original[3]()is not data['admitted_entry']
            or original[4]!=data['primitive']):return None
    parent=_fields(data['candidate'])
    if (parent['consumed']is not True or parent['config']()is not data['config']
            or _g_builtin_pin(_raw_snapshot(data['admitted_entry']))!=parent['entry_pin']):return None
    return data


def _import_current(capability,*,physical):
    data=_capability_original(capability)
    if data is None:return False
    parent=_fields(data['candidate']);config=data['config']
    if not physical:return True
    from .knowledge_resume_normal import original_normal_runtime
    runtime=original_normal_runtime(config)
    if runtime is None or runtime is not parent['runtime']():return False
    # Parent readback returns owned DATA; a boolean check never lends its input.
    admitted=committed_snapshot(data['admitted_entry'],out_dir=parent['origin_run'])
    if admitted is None or _g_builtin_pin(_raw_snapshot(admitted))!=parent['entry_pin']:return False
    if _configuration(runtime,config,_raw_snapshot(admitted)['file'])!=parent['configuration']:return False
    from .refutation_source import capture_source_identity
    current=capture_source_identity(parent['target'],_raw_snapshot(admitted)['file'])
    return (current is not None
        and _g_builtin_pin(_read_g_fields(current,_SOURCE_LAYOUT))==_g_builtin_pin(_read_g_fields(parent['source'],_SOURCE_LAYOUT))
        and _capability_original(capability)is not None)


def allow_original_import_projection(entry):
    capability=_ACTIVE_IMPORT.get();data=_capability_original(capability)
    frame=sys._getframe(1)
    return (data is not None and frame.f_code is _OUTCOME_CODE
        and _outcome_factory()is _ORIGINAL_OUTCOME and entry is data['admitted_entry'])


def construct_original_import_outcome(capability):
    if sys._getframe(1).f_code is not _IMPORT_CODE or not _import_current(capability,physical=True):
        raise ValueError('ordinary import projection not original current consumer')
    data=_capability_original(capability);token=_ACTIVE_IMPORT.set(capability)
    try:
        outcome=_ORIGINAL_OUTCOME(data['admitted_entry'])
    finally:_ACTIVE_IMPORT.reset(token)
    if _outcome_factory()is not _ORIGINAL_OUTCOME or _ORIGINAL_OUTCOME.__code__ is not _OUTCOME_CODE:
        raise ValueError('ordinary import original projection code changed')
    if (outcome.reused is not True or outcome.cost_usd!=0.0
            or outcome.tokens_in!=0 or outcome.tokens_out!=0):
        raise ValueError('ordinary import projection carries new spend')
    # The actual final eligibility occurrence, not the predecessor's old line.
    _g()._g_write(outcome,'line',_fields(data['candidate'])['span'][0])
    return outcome


def original_import_span(capability):
    if sys._getframe(1).f_code is not _IMPORT_CODE or not _import_current(capability,physical=True):
        raise ValueError('ordinary import span not original current consumer')
    return _fields(_capability_original(capability)['candidate'])['span']


def _source_family(state):
    if type(state)is not _State or _identity_get(_STATES,state)!=_state_proof(state):return False
    return _import_current(_read(state,'capability'),physical=False)


def _outcome_state(outcome):
    state=_ACTIVE_IMPORT.get()
    return state if type(state)is _State and _source_family(state) and _read(state,'outcome')is outcome else None


def original_import_collector_fields(outcome,gap,locals_):
    state=_outcome_state(outcome)
    if state is None:return False
    g=_g()
    if sys._getframe(1).f_code is not g.original_collector_fields.__code__:
        raise ValueError('ordinary import collector fields not actual G join')
    if (_read(state,'phase')!='processed' or _read(state,'gap')is not gap
            or not _import_current(_read(state,'capability'),physical=True)):
        raise ValueError('ordinary import collector original input unavailable')
    expected=locals_.get('qualified')or ''
    weaknesses=locals_.get('weaknesses')
    after=g._material(outcome);before=dict(_read(state,'material')[4]);now=dict(after[4])
    if (g._g_read(outcome,'function_qualified')!=expected
            or weaknesses is not None and _g_builtin_pin(g._g_read(outcome,'weaknesses'))!=_g_builtin_pin(weaknesses)
            or any(now[name]!=pin for name,pin in before.items()if name not in ('function_qualified','weaknesses'))
            or weaknesses is None and now['weaknesses']!=before['weaknesses']
            or any(a is not b for a,b in zip(after[1:4],_read(state,'material')[1:4]))):
        raise ValueError('ordinary import collector changed nonpresentation material')
    from core.coverage.ordinary_commit import KEY
    review=g._g_clone_data(g._g_read(outcome,'review_result'));history=review['review_claims']
    if history.pop(KEY,None)!=_read(state,'descriptor'):raise ValueError('ordinary import descriptor changed')
    without=g._copy_outcome(outcome);g._g_write(without,'review_result',review)
    value={**_read(state,'descriptor'),'processed_material':g._material(without)[0]}
    history[KEY]=value;g._g_write(outcome,'review_result',review)
    material=g._material(outcome)
    with _LOCK:
        if not _source_family(state)or not g._same_material(outcome,material):
            raise ValueError('ordinary import collector final identity changed')
        _transition(state,material=material,descriptor=value)
    return g._g_clone_data(g._g_read(outcome,'review_result')['review_claims'])


def _entry_current(state,entry,*,written=False):
    g=_g()
    if (not _source_family(state) or type(entry)is not g._OriginalJournalEntry
            or _read(state,'entry')is not entry
            or g._collector_entry_pin(entry)!=_read(state,'entry_pin')):
        return False
    values=_read_g_fields(entry,g._LAYOUTS[g._OriginalJournalEntry])
    if not written:
        return values['integrity']is None and values['run_path']is None
    return (type(values['run_path'])is str
        and values['run_path']==_read(state,'descriptor')['run_binding']
        and type(values['integrity'])is str and 0<len(values['integrity'])<=512)


def original_import_collector_entry(outcome,gap,entry_values):
    """Actual original collector constructs import row before physical callbacks."""
    state=_outcome_state(outcome)
    if state is None:return None
    g=_g()
    if sys._getframe(1).f_code is not g.original_collector_entry.__code__:
        raise ValueError('ordinary import entry not original collector join')
    if (_read(state,'phase')!='processed' or _read(state,'gap')is not gap
            or _read(state,'entry')is not None
            or not g._same_material(outcome,_read(state,'material'))):
        raise ValueError('ordinary import entry input unavailable')
    supplied=_g_clone_data(entry_values)
    if type(supplied)is not dict or frozenset(supplied)!=frozenset(g._COLLECTOR_ENTRY_KEYS):
        raise ValueError('ordinary import original constructor fields changed')
    expected={
        'file':g._g_read(outcome,'file'),'function':g._g_read(outcome,'function'),
        'verdict':g._g_read(outcome,'status'),'body':g._g_read(outcome,'body')or '',
        'function_qualified':g._g_read(outcome,'function_qualified')or None,
        'model':g._g_read(outcome,'model')or None,'cost_usd':g._g_read(outcome,'cost_usd')or None,
        'duration_s':g._g_read(outcome,'duration_s')or None,
        'review_claims':g._g_read(outcome,'review_result')['review_claims'],
        'line_start':_read(state,'descriptor')['occurrence'][2],
    }
    if any(_g_builtin_pin(supplied[name])!=_g_builtin_pin(value)for name,value in expected.items()):
        raise ValueError('ordinary import entry mapped fields changed')
    values={}
    for name,default,factory in g._ENTRY_CONSTRUCTOR_DEFAULTS:
        if name in supplied:values[name]=supplied[name]
        elif factory is list:values[name]=[]
        elif factory is dict:values[name]={}
        elif factory is not MISSING:raise ValueError('ordinary import nonoriginal entry factory')
        elif default is MISSING:raise ValueError('ordinary import missing entry argument')
        else:values[name]=_g_clone_data(default)
    entry=_construct_g_record(g._LAYOUTS[g._OriginalJournalEntry],values)
    pin=g._collector_entry_pin(entry)
    # Original constructor/layout and every row field are frozen BEFORE source,
    # parent-artifact/config callbacks. No callback can choose a later baseline.
    with _LOCK:
        if not _source_family(state)or not g._same_material(outcome,_read(state,'material')):
            raise ValueError('ordinary import constructor material changed')
        _transition(state,entry=entry,entry_pin=pin)
    if not _import_current(_read(state,'capability'),physical=True):
        raise ValueError('ordinary import constructor source unavailable')
    with _LOCK:
        if not _entry_current(state,entry)or not g._same_material(outcome,_read(state,'material')):
            raise ValueError('ordinary import constructor final pin changed')
    return entry


def append_original_import_publication(out_dir,entry,outcome,gap,target_path):
    state=_outcome_state(outcome)
    if state is None:return False
    g=_g()
    if sys._getframe(1).f_code is not g.append_original_ordinary_publication.__code__:
        raise ValueError('ordinary import append not original collector join')
    data=_capability_original(_read(state,'capability'));parent=_fields(data['candidate'])
    if (Path(out_dir).resolve()!=_read(state,'root')or Path(target_path).resolve()!=Path(parent['target'])
            or _read(state,'phase')!='processed'or gap is not _read(state,'gap')
            or not _entry_current(state,entry)
            or descriptor(entry)!=_read(state,'descriptor')
            or not _import_current(_read(state,'capability'),physical=True)
            or not g._same_material(outcome,_read(state,'material'))):
        raise ValueError('ordinary import publication input changed')
    pending=_new(_PendingImport,state=state,entry=entry,out_dir=out_dir)
    with _LOCK:
        if (not _entry_current(state,entry)
                or not g._same_material(outcome,_read(state,'material'))):
            raise ValueError('ordinary import publication state changed')
        _transition(state,pending=pending,phase='writing')
        _identity_set(_PENDING,pending,(ref(state),ref(entry),id(out_dir),False,None))
    from core.coverage.journal import _original_ordinary_pending_write,_original_ordinary_pending_readback
    from core.coverage.ordinary_commit import signed_row_sha256,_canonical
    _original_ordinary_pending_write(pending,out_dir,entry)
    if not _entry_current(state,entry,written=True):
        raise ValueError('ordinary import written constructor pin changed')
    raw=_raw_snapshot(entry);digest=signed_row_sha256(raw)
    with _LOCK:
        _write(pending,'raw',raw);_write(pending,'digest',digest)
        _identity_set(_PENDING,pending,(ref(state),ref(entry),id(out_dir),True,digest))
    actual=_original_ordinary_pending_readback(pending)
    if (not _entry_current(state,entry,written=True)
            or signed_row_sha256(_raw_snapshot(actual))!=digest):
        raise ValueError('ordinary import exact signed row readback mismatch')
    if (not _import_current(_read(state,'capability'),physical=True)
            or not _entry_current(state,entry,written=True)
            or not g._same_material(outcome,_read(state,'material'))):
        raise ValueError('ordinary import postwrite source or parent refused')
    from core.coverage import journal_mac
    value=_read(state,'descriptor');pin=_g_builtin_pin(raw)
    if not journal_mac.verify_row(raw,raw.get('integrity')):raise ValueError('ordinary import signed row unavailable')
    payload={'version':1,'role':value['role'],'commit_id':value['commit_id'],
        'run_binding':value['run_binding'],'signed_row_sha256':digest,
        'descriptor_sha256':__import__('hashlib').sha256(_canonical(value)).hexdigest(),
        'linearization':'original-ordinary-g-cas-v1'}
    committed=_new(_CommittedImport,state=state,pending=pending,raw=raw,descriptor=value,
        root=_read(state,'root'),payload=payload)
    with _LOCK:
        if (not _source_family(state)or _read(state,'phase')!='writing'
                or not _entry_current(state,entry,written=True)
                or _g_builtin_pin(_raw_snapshot(entry))!=pin
                or not g._same_material(outcome,_read(state,'material'))):
            raise ValueError('ordinary import semantic commit CAS refused')
        _transition(state,committed=committed,phase='committed')
        _identity_set(_COMMITS,committed,(ref(state),ref(pending),id(raw),pin,
            _g_builtin_pin(value),_g_builtin_pin(payload)))
    from core.coverage.ordinary_commit import write_original_commit
    write_original_commit(committed)
    with _LOCK:
        if (not _entry_current(state,entry,written=True)
                or not g._same_material(outcome,_read(state,'material'))):
            raise ValueError('ordinary import committed history changed before live ACK')
        _transition(state,phase='acknowledged')
    return True


def original_import_pending_write(pending,out_dir,entry):
    if type(pending)is not _PendingImport:return None
    state=_read(pending,'state');row=_identity_get(_PENDING,pending)
    with _LOCK:
        if (row is None or row[0]()is not state or row[1]()is not entry
                or row[2]!=id(out_dir)or row[3]is not False
                or _read(pending,'out_dir')is not out_dir or _read(pending,'entry')is not entry
                or not _source_family(state)or _read(state,'phase')!='writing'
                or _read(state,'pending')is not pending
                or not _entry_current(state,entry)
                or not _g()._same_material(_read(state,'outcome'),_read(state,'material'))):return False
        _write(pending,'write_started',True)
        _identity_set(_PENDING,pending,(*row[:3],True,None))
        return True


def original_import_pending_binding(pending):
    if type(pending)is not _PendingImport:return None
    row=_identity_get(_PENDING,pending);state=_read(pending,'state')
    if (row is None or row[0]()is not state or row[3]is not True or row[4]is None
            or _read(pending,'digest')!=row[4]or not _source_family(state)
            or _read(state,'phase')!='writing'
            or not _entry_current(state,_read(pending,'entry'),written=True)
            or not _g()._same_material(_read(state,'outcome'),_read(state,'material'))):
        raise ValueError('ordinary import raw readback not actual writer')
    return _read(pending,'out_dir'),row[4]


def original_import_commit_payload(committed):
    if type(committed)is not _CommittedImport:return None
    data=_read_g_fields(committed,_LAYOUTS[_CommittedImport]);row=_identity_get(_COMMITS,committed)
    if (row is None or row[0]()is not data['state']or row[1]()is not data['pending']
            or id(data['raw'])!=row[2]or _g_builtin_pin(data['raw'])!=row[3]
            or _g_builtin_pin(data['descriptor'])!=row[4]or _g_builtin_pin(data['payload'])!=row[5]
            or not _source_family(data['state'])or _read(data['state'],'committed')is not committed
            or _read(data['state'],'phase')not in ('committed','acknowledged')):
        raise ValueError('ordinary import commit not original semantic CAS')
    return data['root'],data['descriptor'],data['raw'],data['payload']


def _original_record(reference):
    """The review that a chain of imports started from.

    Each import was admitted together with everything it refers to, so a new one
    refers to the original record and not to the import before it. Otherwise
    the record would grow with every resume until its size limit refused it.
    """
    while reference['descriptor']['disposition']=='actual-maintained-fold-import':
        earlier=reference['descriptor']['predecessor_commit']
        if type(earlier)is not dict or 'descriptor'not in earlier:break
        reference={'origin_run':reference['origin_run'],**earlier}
    return reference


def publish_original_import(capability,outcome,gap,config):
    """Actual importer processing END -> original writer ACK -> caller may tally."""
    if sys._getframe(1).f_code is not _IMPORT_CODE or not _import_current(capability,physical=True):
        raise ValueError('ordinary import not original current processing end')
    data=_capability_original(capability);parent=_fields(data['candidate']);g=_g()
    if (data['config']is not config or outcome.reused is not True or outcome.cost_usd!=0.0
            or outcome.tokens_in!=0 or outcome.tokens_out!=0):
        raise ValueError('ordinary import cannot create new model spend')
    material=g._material(outcome)
    from core.coverage.ordinary_commit import KEY,ROLE,signed_row_sha256
    from core.coverage.journal_mac import audit_log_run_binding
    raw=_raw_snapshot(data['admitted_entry']);old=descriptor(raw)
    if old is None:raise ValueError('ordinary import parent descriptor unavailable')
    review=g._g_clone_data(g._g_read(outcome,'review_result'));history=review.get('review_claims')
    if type(history)is not dict:raise ValueError('ordinary import original history unavailable')
    history.pop(KEY,None)
    token=uuid4().hex
    value={'version':2,'role':ROLE,'commit_id':token,'run_binding':audit_log_run_binding(config.out_dir),
        'occurrence':[outcome.file,outcome.function,outcome.line],'owner_generation':0,
        'pass_id':'import:'+token,'attempt_id':'import:'+token,
        'native_material':old['native_material'],'processed_material':material[0],
        'accounting_complete':True,'new_spend_usd':0.0,
        'contributors':[{'kind':'actual-maintained-fold-import','import_id':token,
            'parent_run':parent['origin_run'],'parent_commit':old['commit_id']}],
        'disposition':'actual-maintained-fold-import',
        'predecessor_commit':_original_record({'descriptor':_g_clone_data(old),
            'row_sha256':signed_row_sha256(raw),'origin_run':parent['origin_run']})}
    if not g._same_material(outcome,material):
        raise ValueError('ordinary import outcome changed during descriptor preparation')
    history[KEY]=value;review['review_claims']=history;g._g_write(outcome,'review_result',review)
    complete=g._material(outcome)
    if not _import_current(capability,physical=True)or not g._same_material(outcome,complete):
        raise ValueError('ordinary import material changed during source checks')
    root=Path(config.out_dir).resolve()
    if not g._same_material(outcome,complete):
        raise ValueError('ordinary import outcome changed during root resolution')
    state=_new(_State,capability=capability,outcome=outcome,material=complete,
        descriptor=value,root=root,gap=gap)
    with _LOCK:_transition(state)
    # Scope owns the state; globals are weak. No raw result -> global run graph.
    token=_ACTIVE_IMPORT.set(state)
    try:
        from .collector import append_journal_for_outcome
        from .orchestrator import _resolved_run_id,_review_source_roots
        acknowledgement=append_journal_for_outcome(out_dir=config.out_dir,target_path=config.target_path,
            source_roots=_review_source_roots(config),run_id=_resolved_run_id(config.out_dir),
            outcome=outcome,gap=gap,checked_by=['audit','journal:recall'])
        if acknowledgement is None or _read(state,'phase')!='acknowledged':
            raise ValueError('ordinary import actual durable writer ACK unavailable')
        admitted=committed_snapshot(acknowledgement,out_dir=root)
        if (admitted is None or not _entry_current(state,acknowledgement,written=True)
                or not g._same_material(outcome,_read(state,'material'))):
            raise ValueError('ordinary import ACK readback or original material unavailable')
        parent_span=parent['span']
        occurrence=(_raw_snapshot(data['admitted_entry'])['file'],
            _raw_snapshot(data['admitted_entry'])['function'],parent_span[0])
        if tuple(value['occurrence'])!=occurrence:
            raise ValueError('ordinary import committed occurrence changed')
        row_pin=_g_builtin_pin(_raw_snapshot(admitted))
        receipt=_new(_ImportAcknowledgement,state=state,entry=admitted,
            occurrence=occurrence,row_pin=row_pin)
        with _LOCK:
            if (not _source_family(state) or _read(state,'phase')!='acknowledged'
                    or not _entry_current(state,acknowledgement,written=True)):
                raise ValueError('ordinary import acknowledgement custody changed')
            _identity_set(_SUPPRESSIONS,receipt,(ref(state),ref(config),ref(admitted),occurrence,row_pin))
        return receipt
    finally:_ACTIVE_IMPORT.reset(token)


def require_original_import_occurrence(receipt,config):
    # The original early importer may return mutable maps, but map contents
    # never constitute suppression authority. Only this exact live producer
    # receipt, current source/parent and signed readback may suppress a gap.
    if type(receipt)is not _ImportAcknowledgement:
        raise ValueError('ordinary import suppression not original ACK')
    data=_read_g_fields(receipt,_LAYOUTS[_ImportAcknowledgement])
    with _LOCK:proof=_identity_get(_SUPPRESSIONS,receipt)
    if (proof is None or proof[0]()is not data['state'] or proof[1]()is not config
            or proof[2]()is not data['entry'] or proof[3]is not data['occurrence']
            or proof[4]is not data['row_pin']
            or type(data['occurrence'])is not tuple or len(data['occurrence'])!=3
            or type(data['occurrence'][0])is not str or type(data['occurrence'][1])is not str
            or type(data['occurrence'][2])is not int):
        raise ValueError('ordinary import suppression receipt changed')
    state=data['state'];g=_g()
    if (not _source_family(state) or _read(state,'phase')!='acknowledged'
            or not _import_current(_read(state,'capability'),physical=True)):
        raise ValueError('ordinary import suppression source unavailable')
    admitted=committed_snapshot(data['entry'],out_dir=_read(state,'root'))
    if (admitted is None or _g_builtin_pin(_raw_snapshot(admitted))!=data['row_pin']
            or _g_builtin_pin(_raw_snapshot(data['entry']))!=data['row_pin']
            or not _entry_current(state,_read(state,'entry'),written=True)
            or not g._same_material(_read(state,'outcome'),_read(state,'material'))
            or not _source_family(state)):
        raise ValueError('ordinary import suppression original readback changed')
    return data['occurrence']


def _outcome_factory():
    from . import verdict_reuse
    return verdict_reuse.outcome_from_entry


_ORIGINAL_OUTCOME=_outcome_factory()
_OUTCOME_CODE=_ORIGINAL_OUTCOME.__code__
_TRANSITION_CODES=(publish_original_import.__code__,original_import_collector_fields.__code__,
                   original_import_collector_entry.__code__,
                   append_original_import_publication.__code__)
