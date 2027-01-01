"""Original live publisher decisions; saved dispositions are advisory DATA only.

A publication retry is one fresh dependency G commit inside the original live
processor. It never retries a model, clears an old ticket, or revives a unit.
"""

from core.schema_constants import AuditStatus as _AuditStatus
_AUDIT_STATUS_CLEAN = _AuditStatus.CLEAN.value
_AUDIT_STATUS_DARK = _AuditStatus.DARK.value
_AUDIT_STATUS_DORMANT = _AuditStatus.DORMANT.value
_AUDIT_STATUS_FINDING = _AuditStatus.FINDING.value
_AUDIT_STATUS_SUSPICIOUS = _AuditStatus.SUSPICIOUS.value

from contextvars import ContextVar
from math import isfinite
from threading import RLock
from types import FunctionType, MemberDescriptorType, GetSetDescriptorType
from uuid import uuid4
from weakref import ref
import sys

from . import ordinary_primary_publication as g
from core.coverage.ordinary_commit import _capture_g_layout, _read_g_fields, _construct_g_record

_LOCK=RLock()
_ATTEMPTS={}  # type: dict[int, tuple[object, ...]]
_ATTEMPT_PINS={}  # type: dict[int, tuple[object, ...]]
_ACTIVE=ContextVar('original_panel_canonical_publication',default=None)
_CUSTODY=None
_ACTION='original_panel_canonical_publication_disposition'
_ROLE='original-panel-canonical-history-not-authority'
_COUNTERS=('reviewed','reused_from_prior','findings','suspicious','clean','dormant','errors')
_ORIGINAL_IMPORTS=(uuid4,_read_g_fields,_construct_g_record,isfinite)


class _Attempt:
    __slots__=('fixed','_pin','__weakref__')


class _Pin:
    __slots__=('values','__weakref__')


_ATTEMPT_LAYOUT=_capture_g_layout(_Attempt,('fixed','_pin'))
_PIN_LAYOUT=_capture_g_layout(_Pin,('values',))


def _read(value):
    with _LOCK:
        raw=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,_ATTEMPT_LAYOUT)
        pin=raw['_pin']
        if type(pin) is not _Pin:
            raise ValueError('original_panel_publication_pin_unavailable')
        values=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(pin,_PIN_LAYOUT)['values']
        if type(_ATTEMPTS) is not dict or len(_ATTEMPTS)>4096 or any(type(key) is not int for key in dict.keys(_ATTEMPTS)):
            raise ValueError('original_panel_publication_private_keys')
        row=dict.get(_ATTEMPTS,id(value))
        if (type(_ATTEMPT_PINS) is not dict or len(_ATTEMPT_PINS)>4096
                or any(type(key) is not int for key in dict.keys(_ATTEMPT_PINS))):
            raise ValueError('original_panel_publication_independent_pin_keys')
        issued=dict.get(_ATTEMPT_PINS,id(value))
        if (type(issued) is not tuple or len(issued)!=4
                or type(issued[0]) is not ref or issued[0]() is not value
                or type(issued[1]) is not ref or issued[1]() is not pin
                or issued[2] is not row or type(issued[3]) is not int or issued[3]!=id(values)):
            raise ValueError('original_panel_publication_independent_state_changed')
    if (type(row) is not tuple or len(row)!=4 or type(row[0]) is not ref
            or type(row[1]) is not ref or row[0]() is not value or row[1]() is not pin
            or type(values) is not tuple or len(values)!=3 or values[0] is not raw['fixed']
            or type(values[1]) is not str or values[1] not in ('pending','aborted','committed','unavailable')
            or type(values[2]) is not bool
            or type(row[2]) is not tuple or len(row[2])!=6
            or type(row[2][0]) is not int or type(row[2][1]) is not str or type(row[2][2]) is not bool
            or type(row[3]) is not ref
            or type(row[2][4]) is not tuple or len(row[2][4])!=15
            or any(type(pointer) is not int for pointer in row[2][4])
            or row[2][:3] != (id(values[0]),values[1],values[2])
            or type(raw['fixed']) is not tuple or len(raw['fixed'])!=15):
        raise ValueError('original_panel_publication_custody_changed')
    if (tuple(id(item) for item in raw['fixed'])!=row[2][4]
            or g._pin_tree(g._g_builtin_pin(raw['fixed'][6]))!=g._pin_tree(row[2][3])
            or g._pin_tree(g._g_builtin_pin(raw['fixed'][13]))!=g._pin_tree(row[2][5])):
        raise ValueError('original_panel_publication_original_DATA_changed')
    return raw['fixed'],values[1],values[2],row


def _transition(value,state,persisted=False):
    caller=sys._getframe(1)
    binding=g._PANEL_PUBLICATION_LOOKUP_BINDING
    if (binding is not g._PANEL_PUBLICATION_ORIGINAL_BINDING
            or not g._original_scalar_function_binding_current(binding,None)
            or binding[2]('_transition').__code__ is not sys._getframe().f_code
            or not any(label in ('_persist','publish_original_panel_publication') and code is caller.f_code
                for label,code in _CUSTODY[18]) or caller.f_globals is not globals()):
        raise ValueError('original_panel_publication_writer_not_original')
    fixed,old,_,row=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    if (type(state) is not str or type(persisted) is not bool
            or (state!=old and (old!='pending' or state not in ('aborted','committed','unavailable')))):
        raise ValueError('original_panel_publication_transition_invalid')
    pin=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,_ATTEMPT_LAYOUT)['_pin']
    values=(fixed,state,persisted)
    with _LOCK:
        if (any(type(key) is not int for key in dict.keys(_ATTEMPTS))
                or any(type(key) is not int for key in dict.keys(_ATTEMPT_PINS))
                or dict.get(_ATTEMPTS,id(value)) is not row):
            raise ValueError('original_panel_publication_transition_raced')
        MemberDescriptorType.__set__(_PIN_LAYOUT[4][0],pin,values)
        next_row=(row[0],row[1],(id(fixed),state,persisted,*row[2][3:]),row[3])
        dict.__setitem__(_ATTEMPTS,id(value),next_row)
        dict.__setitem__(_ATTEMPT_PINS,id(value),(row[0],row[1],next_row,id(values)))


def _frame(config,result,outcome,gap):
    frame=sys._getframe(2)
    if (frame.f_code is not g._PROCESSOR_CODE or frame.f_globals is not _CUSTODY[0]
            or any(frame.f_locals.get(name) is not item for name,item in (
                ('config',config),('result',result),('outcome',outcome),('gap',gap)))):
        raise ValueError('original_panel_publication_not_original_publisher')
    epoch=g._epoch()
    if (epoch is None or g._g_read(epoch,'active') is not True
            or g._g_read(epoch,'config') is not config or g._g_read(epoch,'result') is not result):
        raise ValueError('original_panel_publication_processor_retired')
    return epoch


def _map(value):
    cls,layout=_CUSTODY[1:3]
    if value is None:return None,None,None
    if type(value) is dict:
        if len(value)>100000 or not (not [_k for _k in list(dict.keys(value)) if type(_k) is not str]):
            raise ValueError('original_panel_publication_map_shape')
        return value,None,None
    if type(value) is not cls:
        raise ValueError('original_panel_publication_map_type')
    raw=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,layout)
    data,lock=raw['_data'],raw['_lock']
    if type(data) is not dict or type(lock) is not g._OriginalLockType:
        raise ValueError('original_panel_publication_map_storage')
    return data,lock,layout


def _map_current(value,data,lock,layout):
    if layout is None:return value is data or (value is None and data is None)
    current=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,layout)
    return current['_data'] is data and current['_lock'] is lock


def begin_original_panel_publication(config,result,outcome,acknowledgement,gap,reviewed_outcomes):
    ticket=g._ticket(outcome)
    if ticket is None:return None
    binding=g._PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_panel_lookup_binding_changed')
    if not binding[2]('original_panel_ticket')(ticket):return None
    epoch=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_frame') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(config,result,outcome,gap)
    if any(g._g_read(ticket,name) is not None for name in ('past','failure','postprocessing','generation_projection')):
        return None
    replacement=_CUSTODY[4].get()
    if replacement is not None:
        previous=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(replacement,_CUSTODY[17])
        if previous['prior'] is not None:
            raise ValueError('original_panel_initial_publication_foreign_replacement')
    committed=g.require_original_completion_or_publication(outcome)
    if g._g_read(g._g_read(committed,'pending'),'entry') is not acknowledgement:
        raise ValueError('original_panel_publication_ACK_changed')
    owner=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(g._g_read(ticket,'receipt'),_CUSTODY[24])['owner']
    owner_data=g._reasoned_owner_data(owner)
    if owner_data is None:raise ValueError('original_panel_publication_owner_changed')
    site=owner_data['occurrence']
    data,lock,layout=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_map') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(reviewed_outcomes)
    key=site[0]+':'+site[1]
    if lock is not None and not g._OriginalLockType.acquire(lock,False):
        raise ValueError('original_panel_publication_map_busy')
    try:
        if data is not None and (len(data)>100000 or not (not [_k for _k in list(dict.keys(data)) if type(_k) is not str])):
            raise ValueError('original_panel_publication_map_shape')
        previous=(False,None) if data is None else (key in data,dict.get(data,key))
        if previous[1] is not None and type(previous[1]) is not g._OUTCOME_TYPE:
            raise ValueError('original_panel_publication_foreign_alias')
    finally:
        if lock is not None:g._OriginalLockType.release(lock)
    material=g._g_read(ticket,'material')
    from .ordinary_generation_transition import _prior_commit_dependency
    dependency=_prior_commit_dependency(ticket)
    fixed=(config,result,outcome,ticket,committed,acknowledgement,
        g._g_clone_data(gap),reviewed_outcomes,(data,lock,layout,previous,key),
        material,epoch,site,(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('uuid4') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))().hex,dependency,owner)
    value=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_construct_g_record') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(_ATTEMPT_LAYOUT,{'fixed':fixed,'_pin':None})
    pin=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_construct_g_record') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(_PIN_LAYOUT,{'values':(fixed,'pending',False)})
    MemberDescriptorType.__set__(_ATTEMPT_LAYOUT[4][1],value,pin)
    issued_values=MemberDescriptorType.__get__(_PIN_LAYOUT[4][0],pin,_Pin)
    removed=[]
    with _LOCK:
        if (type(_ATTEMPT_PINS) is not dict or len(_ATTEMPT_PINS)>4096
                or any(type(key) is not int for key in dict.keys(_ATTEMPT_PINS))
                or any(type(key) is not int for key in dict.keys(_ATTEMPTS))):
            raise ValueError('original_panel_publication_private_keys')
        # Dead weak entries contain no owner/runtime references.
        for identity,row in tuple(dict.items(_ATTEMPTS)):
            if type(identity) is int and type(row) is tuple and len(row)==4 and type(row[0]) is ref and row[0]() is None:
                removed.append(dict.pop(_ATTEMPTS,identity,None))
                removed.append(dict.pop(_ATTEMPT_PINS,identity,None))
        if len(_ATTEMPTS)>=4096:raise ValueError('original_panel_publication_bound')
        row=(ref(value),ref(pin),(id(fixed),'pending',False,g._g_builtin_pin(fixed[6]),tuple(id(item) for item in fixed),g._g_builtin_pin(fixed[13])),ref(g._g_read(epoch,'runtime')))
        dict.__setitem__(_ATTEMPTS,id(value),row)
        dict.__setitem__(_ATTEMPT_PINS,id(value),(row[0],row[1],row,id(issued_values)))
    removed.clear()  # No removed record/finalizer is released under the private lock.
    # Authentic epoch/strong storage owns this pin until original retirement.
    history=g._g_read(epoch,'generation_history')
    if type(history) is not tuple or len(history)>32:raise ValueError('original_panel_publication_history_bound')
    g._g_write(epoch,'generation_history',(*history,value))
    (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_persist') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    return value


def _payload(value):
    fixed,state,_,_=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_live') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    ticket,committed=fixed[3:5]
    descriptor=g._g_read(ticket,'descriptor')
    return {'action':_ACTION,'role':_ROLE,'schema_version':1,'attempt_id':fixed[12],
        'state':state,'occurrence':list(fixed[11]),'generation':descriptor['pass_id'],
        'commit_id':descriptor['commit_id'],'signed_row_sha256':g._g_read(committed,'digest'),
        'descriptor':g._g_clone_data(descriptor),'authoritative':False}


def _persist(value):
    caller=sys._getframe(1)
    binding=g._PANEL_PUBLICATION_LOOKUP_BINDING
    if (binding is not g._PANEL_PUBLICATION_ORIGINAL_BINDING
            or not g._original_scalar_function_binding_current(binding,None)
            or binding[2]('_persist').__code__ is not sys._getframe().f_code
            or not any(label in ('begin_original_panel_publication','publish_original_panel_publication','_begin_retry_attempt') and code is caller.f_code
                for label,code in _CUSTODY[18]) or caller.f_globals is not globals()):
        raise ValueError('original_panel_publication_writer_not_original')
    fixed,state,_,_=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    writer=_CUSTODY[15]
    payload=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_payload') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    root=g._reasoned_owner_data(fixed[14])['out_dir']
    try:
        if not g._original_scalar_function_binding_current(writer,(('expected_data_home',None),)):
            raise ValueError('original_panel_publication_writer_changed')
        writer[2](root,payload)
        if not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_disposition_rows_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,payload):
            raise ValueError('original_panel_publication_disposition_readback')
    except Exception as error:
        if g._protected(error):raise
        return False
    if (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)[1]!=state:return False
    (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_transition') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,state,True)
    return True


def _live(value):
    fixed,state,persisted,row=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    config,result,original,ticket,committed,acknowledgement,gap,reviewed_outcomes,map_fields,material,epoch,site,identity,dependency,owner=fixed
    stage=g._g_read(ticket,'stage')
    if (type(stage) is not str or stage!='acknowledged' or not g._reasoned_storage_current(epoch)
            or g._g_read(epoch,'config') is not config or g._g_read(epoch,'result') is not result
            or g._g_read(epoch,'runtime') is not row[3]()
            or g._g_read(ticket,'epoch') is not epoch
            or g._g_read(ticket,'material') is not material or not g._same_material(original,material)
            or g._reasoned_owner_data(owner) is None or not g._native_pure(ticket)):
        raise ValueError('original_panel_publication_lifetime_changed')
    return fixed,state,persisted,row


def _original_abort_current(value,*,physical=False):
    if type(physical) is not bool:return False
    try:
        fixed,state,persisted,_=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_live') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
        if state!='aborted' or persisted is not True:return False
        if physical:
            from core.coverage.ordinary_commit import predecessor_admitted
            return ((g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_disposition_rows_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_payload') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value))
                and g._native_physical(fixed[3])
                and predecessor_admitted(fixed[13],g._reasoned_owner_data(fixed[14])['out_dir'])
                and (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_abort_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,physical=False))
        return True
    except ValueError:
        return False


def require_original_retry(value,original):
    frame=sys._getframe(1)
    if (frame.f_code is not _CUSTODY[5] or frame.f_globals is not _CUSTODY[6]
            or _ACTIVE.get() is not value or not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_abort_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,physical=True)
            or g._epoch() is not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)[0][10]
            or g._g_read((g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)[0][10],'active') is not True):
        raise ValueError('original_panel_retry_not_original_dependency_producer')
    fixed=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)[0]
    if fixed[2] is not original or frame.f_locals.get('before') is not original:
        raise ValueError('original_panel_retry_original_material_changed')
    owner=g._reasoned_owner_data(fixed[14])
    if owner is None:raise ValueError('original_panel_retry_owner_unavailable')
    return fixed[3],fixed[4],fixed[13],owner['out_dir']


def _canonical_once(value,outcome,acknowledgement):
    caller=sys._getframe(1)
    binding=g._PANEL_PUBLICATION_LOOKUP_BINDING
    if (binding is not g._PANEL_PUBLICATION_ORIGINAL_BINDING
            or not g._original_scalar_function_binding_current(binding,None)
            or binding[2]('_canonical_once').__code__ is not sys._getframe().f_code
            or not any(label in ('publish_original_panel_publication',) and code is caller.f_code
                for label,code in _CUSTODY[18]) or caller.f_globals is not globals()):
        raise ValueError('original_panel_publication_writer_not_original')
    finite=_ORIGINAL_IMPORTS[3]
    fixed,state,_,row=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_live') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    if (state!='pending' or g._epoch() is not fixed[10]
            or g._g_read(fixed[10],'active') is not True):
        raise ValueError('original_panel_publication_attempt_used')
    config,result,_,_,_,_,gap,map_object,map_fields,_,epoch,site,_,_,_=fixed
    state_lock=_LOCK;registry=_ATTEMPTS;issued_registry=_ATTEMPT_PINS;attempt_layout=_ATTEMPT_LAYOUT;pin_layout=_PIN_LAYOUT;custody=_CUSTODY
    data,map_lock,layout,old_alias,map_key=map_fields
    ticket=g._ticket(outcome)
    committed=g.require_original_completion_or_publication(outcome)
    if g._g_read(g._g_read(committed,'pending'),'entry') is not acknowledgement:
        raise ValueError('original_panel_publication_current_ACK_changed')
    material=g._g_read(ticket,'material')
    fields=g._material_values(outcome)
    status,cost,error=fields['status'],fields['cost_usd'],fields['error_class']
    if (type(status) is not str or status not in (_AUDIT_STATUS_FINDING, _AUDIT_STATUS_SUSPICIOUS, _AUDIT_STATUS_CLEAN, _AUDIT_STATUS_DORMANT, _AUDIT_STATUS_DARK,)
            or fields['reused'] is not False
            or type(cost) not in (int,float) or not (finite)(cost) or cost<0
            or not (error is None or type(error) is str and error=='')):
        raise ValueError('original_panel_publication_counter_values')
    snapshot=g._reasoned_result_snapshot(result)
    owner=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(g._g_read(ticket,'receipt'),_CUSTODY[24])['owner']
    owner_fields=g._reasoned_owner_data(owner)
    owner_pin=None if owner_fields is None else tuple(owner_fields[name] for name in g._REASONED_OWNER_NAMES)
    storage=g._reasoned_storage_record(epoch)
    # G deliberately retains the first participant receipt. Its aggregate,
    # not that participant, owns the ordinary occurrence registry slot.
    panel_binding=g._PANEL_LOOKUP_BINDING
    if (not g._original_scalar_function_binding_current(panel_binding,None)
            or panel_binding[2]('original_panel_participant_current')(owner) is not True):
        raise ValueError('original_panel_publication_participant_not_current')
    relation_namespace,relation_tables=_CUSTODY[26]
    relation_names=('_PARTICIPANTS','_MEMBERS','_MEMBER_PINS','_SESSIONS','_SESSION_PINS')
    if (type(relation_namespace) is not dict
            or not (not [_k for _k in list(dict.keys(relation_namespace)) if type(_k) is not str])
            or type(relation_tables) is not tuple or len(relation_tables)!=5
            or any(dict.get(relation_namespace,name) is not table
                for name,table in zip(relation_names,relation_tables))
            or any(type(table) is not dict or len(table)>65536
                or any(type(identity) is not int for identity in dict.keys(table)) for table in relation_tables)):
        raise ValueError('original_panel_publication_participant_registry_changed')
    participant_row=dict.get(relation_tables[0],id(owner))
    if (type(owner_pin) is not tuple or len(owner_pin)!=9
            or type(participant_row) is not tuple or len(participant_row)!=4 or participant_row[0] is not owner
            or type(participant_row[3]) is not tuple or len(participant_row[3])!=9
            or any(actual is not original for actual,original in zip(participant_row[3],owner_pin))):
        raise ValueError('original_panel_publication_participant_relation_changed')
    member_key=participant_row[1];aggregate=participant_row[2]
    member_row=dict.get(relation_tables[1],id(member_key))
    member_pin=dict.get(relation_tables[2],id(member_key))
    if (type(member_row) is not tuple or len(member_row)!=2 or member_row[0] is not member_key
            or type(member_pin) is not tuple or len(member_pin)!=3 or member_pin[0] is not member_key
            or member_pin[1] is not member_row[1] or type(member_pin[1]) is not dict
            or type(member_pin[2]) is not tuple or len(member_pin[2])>32
            or any(type(item) is not tuple or len(item)!=2 or type(item[0]) is not str for item in member_pin[2])
            or not (not [_k for _k in list(dict.keys(member_pin[1])) if type(_k) is not str])
            or len(member_pin[1])!=len(member_pin[2])
            or any(dict.get(member_pin[1],name) is not original for name,original in member_pin[2])):
        raise ValueError('original_panel_publication_participant_member_changed')
    member_fields=dict(member_pin[2]);session=dict.get(member_fields,'session')
    session_row=dict.get(relation_tables[3],id(session))
    session_pin=dict.get(relation_tables[4],id(session))
    if (dict.get(member_fields,'owner') is not owner
            or type(session_row) is not tuple or len(session_row)!=2 or session_row[0] is not session
            or type(session_pin) is not tuple or len(session_pin)!=11 or session_pin[0] is not session
            or session_pin[1] is not session_row[1] or type(session_pin[1]) is not dict
            or type(session_pin[2]) is not tuple or len(session_pin[2])!=13
            or session_pin[2][4] is not aggregate or type(session_pin[4]) is not tuple
            or not any(actual is member_key for actual in session_pin[4])
            or type(session_pin[2][11]) is not tuple or len(session_pin[2][11])!=9
            or type(session_pin[2][12]) is not tuple or len(session_pin[2][12])!=3
            or type(session_pin[2][12][0]) is not dict
            or type(session_pin[2][12][1]) is not int or session_pin[2][12][1]<=0
            or (session_pin[2][12][2] is not None
                and (type(session_pin[2][12][2]) is not int or session_pin[2][12][2]<=0))):
        raise ValueError('original_panel_publication_participant_session_changed')
    aggregate_fields=g._reasoned_owner_data(aggregate)
    if (aggregate_fields is None or aggregate_fields['registry'] is not owner_fields['registry']
            or aggregate_fields['config'] is not config or aggregate_fields['occurrence']!=site
            or any(aggregate_fields[name] is not original for name,original in zip(
                g._REASONED_OWNER_NAMES,session_pin[2][11]))):
        raise ValueError('original_panel_publication_aggregate_owner_changed')
    if (snapshot is None or owner_pin is None or storage is None
            or any(occurrence==site for _,occurrence in snapshot[2])
            or not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_map_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(map_object,data,map_lock,layout)):
        raise ValueError('original_panel_publication_slot_unavailable')
    owner_namespace,owner_lock=_CUSTODY[25]
    if (type(owner_namespace) is not dict
            or not (not [_k for _k in list(dict.keys(owner_namespace)) if type(_k) is not str])
            or dict.get(owner_namespace,'_RUN_OWNER_LOCK') is not owner_lock
            or type(owner_lock) is not g._OriginalRLockType):
        raise ValueError('original_panel_publication_owner_lock_changed')
    # Capture AFTER original collector/ACK enrichment, using actual C fields.
    # No pre-collector material/descriptor pointer is treated as permanent.
    read_fields=_ORIGINAL_IMPORTS[1]
    ticket_pin=g._g_read(ticket,'_pin')
    current_pending=g._g_read(committed,'pending')
    guarded=[]
    for subject,original_layout in (
            (ticket,g._LAYOUTS[g._Processing]),(ticket_pin,g._LAYOUTS[g._TicketPin]),
            (owner,g._REASONED_OWNER_LAYOUT),(aggregate,g._REASONED_OWNER_LAYOUT),
            (epoch,g._LAYOUTS[g._Processor]),
            (storage[2],storage[0]),(storage[3],storage[1]),(storage[3],custody[23])):
        current=read_fields(subject,original_layout)
        guarded.append((subject,original_layout,tuple(current[name] for name in original_layout[1])))
    # Authenticate the actual original ACK registry wrapper and immutable
    # descriptor VALUE proof; C field identity alone cannot detect in-place DATA.
    ack_pin=read_fields(ticket_pin,g._LAYOUTS[g._TicketPin])
    ack_original,ack_state=ack_pin['original'],ack_pin['state']
    if (type(ack_original) is not tuple or len(ack_original)!=9
            or type(ack_state) is not tuple or len(ack_state)!=4
            or ack_state[0] is not outcome or ack_state[1] is not material
            or type(ack_state[2]) is not dict or type(ack_state[3]) is not str
            or ack_state[3]!='acknowledged'):
        raise ValueError('original_panel_publication_ACK_pin_shape')
    ack_namespace=vars(g)
    if type(ack_namespace) is not dict or not (not [_k for _k in list(dict.keys(ack_namespace)) if type(_k) is not str]):
        raise ValueError('original_panel_publication_ACK_namespace')
    ack_tickets=dict.get(ack_namespace,'_TICKETS')
    if (type(ack_tickets) is not dict or any(type(identity) is not int for identity in dict.keys(ack_tickets))):
        raise ValueError('original_panel_publication_ACK_registry')
    ack_entry=dict.get(ack_tickets,id(ticket))
    if (type(ack_entry) is not tuple or len(ack_entry)!=2
            or type(ack_entry[0]) is not ref or ack_entry[0]() is not ticket):
        raise ValueError('original_panel_publication_ACK_entry')
    ack_registered=ack_entry[1]
    if (type(ack_registered) is not tuple or len(ack_registered)!=4
            or type(ack_registered[0]) is not ref or ack_registered[0]() is not ticket_pin
            or type(ack_registered[1]) is not tuple or len(ack_registered[1])!=9
            or any(type(identity) is not int for identity in ack_registered[1])
            or type(ack_registered[2]) is not tuple or len(ack_registered[2])!=3
            or any(type(identity) is not int for identity in ack_registered[2])
            or ack_registered[1]!=tuple(id(item) for item in ack_original)
            or ack_registered[2]!=tuple(id(item) for item in ack_state[:3])
            or type(ack_registered[3]) is not tuple or len(ack_registered[3])!=3
            or type(ack_registered[3][2]) is not str or ack_registered[3][2]!='acknowledged'
            or type(ack_registered[3][1]) is not tuple or len(ack_registered[3][1])!=2
            or ack_registered[3][1][0] is not dict):
        raise ValueError('original_panel_publication_ACK_state_proof')
    descriptor,descriptor_pin=ack_state[2],ack_registered[3][1]
    result_dict=GetSetDescriptorType.__get__(_CUSTODY[3],result,g._RESULT_TYPE)
    # The complete independent rollback baseline is read while the genuine
    # result/map/owner locks exclude concurrent canonical mutation.
    with snapshot[0]:
        if map_lock is not None and not g._OriginalLockType.acquire(map_lock,False):
            raise ValueError('original_panel_publication_final_map_busy')
        try:
            with owner_lock,storage[8],storage[7]:
                # Unrelated original workers may have legitimately appended
                # before this result lock was acquired. Capture their current
                # result DATA here; candidate/source/G custody is not rebased.
                current_result=read_fields(result,g._RESULT_LAYOUT)
                if (current_result['_lock'] is not snapshot[0]
                        or current_result['outcomes'] is not snapshot[1] or len(snapshot[1])>65536):
                    raise ValueError('original_panel_publication_result_storage_changed')
                present=[]
                for prior in tuple(snapshot[1]):
                    prior_fields=read_fields(prior,g._LAYOUTS[g._OUTCOME_TYPE])
                    prior_site=tuple(prior_fields[name] for name in ('file','function','line'))
                    if (type(prior_site[0]) is not str or type(prior_site[1]) is not str
                            or type(prior_site[2]) is not int or prior_site==site):
                        raise ValueError('original_panel_publication_newer_slot_present')
                    present.append((id(prior),prior_site))
                snapshot=(snapshot[0],snapshot[1],tuple(present))
                if (not g._processed_pure(ticket,outcome)
                        or not g._reasoned_owner_current(owner,owner_pin)
                        or not g._reasoned_result_current(result,snapshot)
                        or not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_map_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(map_object,data,map_lock,layout)
                        or (data is not None and (len(data)>100000
                            or not (not [_k for _k in list(dict.keys(data)) if type(_k) is not str])
                            or dict.get(data,map_key) is not fixed[2]))):
                    raise ValueError('original_panel_publication_final_custody_changed')
                counters={name:dict.get(result_dict,name) for name in (*_COUNTERS,'total_cost_usd')}
                if (any(type(counters[name]) is not int for name in _COUNTERS)
                        or type(counters['total_cost_usd']) not in (int,float)
                        or not (finite)(counters['total_cost_usd'])):
                    raise ValueError('original_panel_publication_counter_storage')
                updates=dict(counters)
                updates['reviewed']+=1;updates['total_cost_usd']+=cost
                field={'finding':'findings','suspicious':'suspicious','clean':'clean','dormant':'dormant','dark':'dormant'}[status]
                updates[field]+=1
                before=tuple(snapshot[1])
                attempt_raw=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,_ATTEMPT_LAYOUT)
                attempt_pin=attempt_raw['_pin']
                attempt_values=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(attempt_pin,_PIN_LAYOUT)['values']
                # LAST original delegate precedes the retained-C/pointer repeat.
                if not g._same_material(outcome,material):
                    raise ValueError('original_panel_publication_final_material_changed')
                final=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
                if (type(result_dict) is not dict or len(result_dict)>512
                        or not (not [_k for _k in list(dict.keys(result_dict)) if type(_k) is not str])):
                    raise ValueError('original_panel_publication_last_result_keys_changed')
                if (final[3] is not row or final[0] is not fixed or final[1]!='pending'
                        or g._g_read(ticket,'material') is not material
                        or GetSetDescriptorType.__get__(_CUSTODY[3],result,g._RESULT_TYPE) is not result_dict
                        or dict.get(result_dict,'outcomes') is not snapshot[1]
                        or dict.get(result_dict,'_lock') is not snapshot[0]
                        or tuple(id(item) for item in snapshot[1])!=tuple(id(item) for item in before)):
                    raise ValueError('original_panel_publication_last_pin_changed')
                if (not g._same_material(outcome,material)
                        or (data is not None and (not (not [_k for _k in list(dict.keys(data)) if type(_k) is not str])
                            or dict.get(data,map_key) is not fixed[2]))
                        or any(type(key) is not int for key in dict.keys(_ATTEMPTS))
                        or dict.get(_ATTEMPTS,id(value)) is not row):
                    raise ValueError('original_panel_publication_last_material_or_map_changed')
                # Only bounded original C-field / builtin DATA reads follow
                # the last delegated material checker. No hashes or I/O.
                last_values=g._material_values(outcome)
                if (g._g_read(outcome,'review_input_scope') is not material[1]
                        or g._g_read(outcome,'binary_publication_scope') is not material[2]
                        or g._g_read(outcome,'claim_refutations') is not material[3]
                        or g._pin_tree(tuple((name,g._g_builtin_pin(item)) for name,item in sorted(last_values.items())))!=g._pin_tree(material[4])
                        or _LOCK is not state_lock or _ATTEMPTS is not registry or _ATTEMPT_PINS is not issued_registry
                        or _ATTEMPT_LAYOUT is not attempt_layout or _PIN_LAYOUT is not pin_layout
                        or _CUSTODY is not custody):
                    raise ValueError('original_panel_publication_last_closed_material_changed')
                for original_layout in (attempt_layout,pin_layout):
                    cls=original_layout[0]
                    if (type.__getattribute__(cls,'__mro__') is not original_layout[2]
                            or any(type.__getattribute__(base,'__dict__').get(name,custody[7]) is not expected
                                for base,name,expected in original_layout[5])):
                        raise ValueError('original_panel_publication_last_private_layout_changed')
                if (type(value) is not attempt_layout[0] or type(attempt_pin) is not pin_layout[0]
                        or MemberDescriptorType.__get__(attempt_layout[4][0],value,attempt_layout[0]) is not fixed
                        or MemberDescriptorType.__get__(attempt_layout[4][1],value,attempt_layout[0]) is not attempt_pin
                        or MemberDescriptorType.__get__(pin_layout[4][0],attempt_pin,pin_layout[0]) is not attempt_values
                        or g._g_read(epoch,'active') is not True):
                    raise ValueError('original_panel_publication_last_attempt_changed')
                if (not (not [_k for _k in list(dict.keys(result_dict)) if type(_k) is not str])
                        or dict.get(result_dict,'outcomes') is not snapshot[1]
                        or dict.get(result_dict,'_lock') is not snapshot[0]
                        or any(type(key) is not int for key in dict.keys(registry))
                        or dict.get(registry,id(value)) is not row
                        or any(type(key) is not int for key in dict.keys(issued_registry))
                        or type(dict.get(issued_registry,id(value))) is not tuple
                        or len(dict.get(issued_registry,id(value)))!=4
                        or dict.get(issued_registry,id(value))[2] is not row
                        or type(dict.get(issued_registry,id(value))[3]) is not int
                        or dict.get(issued_registry,id(value))[3]!=id(attempt_values)):
                    raise ValueError('original_panel_publication_final_container_changed')
                if layout is not None:
                    cls=layout[0]
                    if (type.__getattribute__(cls,'__mro__') is not layout[2]
                            or any(type.__getattribute__(base,'__dict__').get(name,_CUSTODY[7]) is not expected
                                for base,name,expected in layout[5])
                            or MemberDescriptorType.__get__(layout[4][0],map_object,cls) is not data
                            or MemberDescriptorType.__get__(layout[4][1],map_object,cls) is not map_lock):
                        raise ValueError('original_panel_publication_last_map_changed')
                # No delegated checker follows these retained-C repeats. The
                # authentic original ticket pin authorizes the collector's
                # successor; arbitrary later state/descriptor swaps do not.
                for subject,original_layout,expected in guarded:
                    cls,names,mro,dictionary,slots,observed=original_layout
                    if (type(subject) is not cls or type.__getattribute__(cls,'__mro__') is not mro
                            or any(type.__getattribute__(base,'__dict__').get(name,custody[7]) is not item
                                for base,name,item in observed)):
                        raise ValueError('original_panel_publication_last_native_layout_changed')
                    if dictionary is None:
                        actual=tuple(MemberDescriptorType.__get__(slot,subject,cls) for slot in slots)
                    else:
                        raw=GetSetDescriptorType.__get__(dictionary,subject,cls)
                        if (type(raw) is not dict or len(raw)>512
                                or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str])):
                            raise ValueError('original_panel_publication_last_native_dictionary_changed')
                        actual=tuple(dict.get(raw,name,custody[7]) for name in names)
                    if any(actual is not original for actual,original in zip(actual,expected)):
                        raise ValueError('original_panel_publication_last_native_custody_changed')
                # The registry maps are shared, so preserve unrelated rows but
                # require THIS exact owner/publication to remain current.
                registry_fields=guarded[-1][2]
                current_owners,active_registry,processing=registry_fields
                if active_registry is not True:
                    raise ValueError('original_panel_publication_last_registry_closed')
                for container in (current_owners,processing,storage[5]):
                    if (type(container) is not dict or len(container)>65536
                            or any(type(key) is not tuple or len(key)!=3
                                or type(key[0]) is not str or type(key[1]) is not str or type(key[2]) is not int
                                for key in dict.keys(container))):
                        raise ValueError('original_panel_publication_last_registry_keys_changed')
                # Original issuance tables/pins bind participant to aggregate.
                # A latest owner read from current_owners cannot supply it.
                if (type(relation_namespace) is not dict
                        or not (not [_k for _k in list(dict.keys(relation_namespace)) if type(_k) is not str])
                        or _CUSTODY[26][0] is not relation_namespace or _CUSTODY[26][1] is not relation_tables
                        or any(dict.get(relation_namespace,name) is not table
                            for name,table in zip(relation_names,relation_tables))
                        or any(type(table) is not dict or len(table)>65536
                            or any(type(identity) is not int for identity in dict.keys(table))
                            for table in relation_tables)
                        or dict.get(relation_tables[0],id(owner)) is not participant_row
                        or dict.get(relation_tables[1],id(member_key)) is not member_row
                        or dict.get(relation_tables[2],id(member_key)) is not member_pin
                        or dict.get(relation_tables[3],id(session)) is not session_row
                        or dict.get(relation_tables[4],id(session)) is not session_pin
                        or type(member_pin[1]) is not dict
                        or not (not [_k for _k in list(dict.keys(member_pin[1])) if type(_k) is not str])
                        or len(member_pin[1])!=len(member_pin[2])
                        or any(dict.get(member_pin[1],name) is not original for name,original in member_pin[2])
                        or type(session_pin[1]) is not dict
                        or not (not [_k for _k in list(dict.keys(session_pin[1])) if type(_k) is not str])
                        or dict.get(session_pin[1],'owner') is not aggregate
                        or dict.get(session_pin[1],'closed') is not False
                        or dict.get(session_pin[1],'members') is not session_pin[3]):
                    raise ValueError('original_panel_publication_last_participant_relation_changed')
                if (dict.get(current_owners,site) is not aggregate
                        or dict.get(storage[5],site) is not committed
                        or dict.get(processing,site) is not current_pending):
                    raise ValueError('original_panel_publication_last_registry_owner_changed')
                if (type(owner_namespace) is not dict
                        or not (not [_k for _k in list(dict.keys(owner_namespace)) if type(_k) is not str])
                        or dict.get(owner_namespace,'_RUN_OWNER_LOCK') is not owner_lock
                        or _CUSTODY[25][0] is not owner_namespace or _CUSTODY[25][1] is not owner_lock
                        or type(ack_namespace) is not dict
                        or not (not [_k for _k in list(dict.keys(ack_namespace)) if type(_k) is not str])
                        or dict.get(ack_namespace,'_TICKETS') is not ack_tickets
                        or type(ack_tickets) is not dict
                        or any(type(identity) is not int for identity in dict.keys(ack_tickets))
                        or dict.get(ack_tickets,id(ticket)) is not ack_entry):
                    raise ValueError('original_panel_publication_last_ACK_registry_changed')
                # Bounded exact-builtins traversal, with no Python checker or
                # equality dispatch on a foreign expected value after this point.
                checks=[(descriptor,descriptor_pin)];remaining=32768
                while checks:
                    remaining-=1
                    if remaining<0:raise ValueError('original_panel_publication_last_descriptor_changed')
                    actual,pin_value=checks.pop()
                    if type(pin_value) is not tuple or len(pin_value)!=2:
                        raise ValueError('original_panel_publication_last_descriptor_changed')
                    kind,expected=pin_value
                    if type(actual) is not kind:
                        raise ValueError('original_panel_publication_last_descriptor_changed')
                    if kind is str or kind is int or kind is float or kind is bool or kind is type(None):
                        if type(expected) is not kind or actual!=expected:
                            raise ValueError('original_panel_publication_last_descriptor_changed')
                    elif kind is tuple or kind is list:
                        if type(expected) is not tuple or len(actual)!=len(expected):
                            raise ValueError('original_panel_publication_last_descriptor_changed')
                        checks.extend(zip(actual,expected))
                    elif kind is dict:
                        if (type(expected) is not tuple or len(actual)!=len(expected)
                                or not (not [_k for _k in list(dict.keys(actual)) if type(_k) is not str])
                                or any(type(item) is not tuple or len(item)!=2 or type(item[0]) is not str
                                    for item in expected)):
                            raise ValueError('original_panel_publication_last_descriptor_changed')
                        checks.extend((dict.get(actual,name,custody[7]),child) for name,child in expected)
                    else:raise ValueError('original_panel_publication_last_descriptor_changed')
                pin=attempt_pin
                committed_values=(fixed,'committed',False)
                committed_row=(row[0],row[1],(id(fixed),'committed',False,*row[2][3:]),row[3])
                try:
                    list.append(snapshot[1],outcome)
                    for name,count in updates.items():dict.__setitem__(result_dict,name,count)
                    if data is not None:dict.__setitem__(data,map_key,outcome)
                    # No fallible revalidating stage transition follows insertion.
                    with state_lock:
                        MemberDescriptorType.__set__(_PIN_LAYOUT[4][0],pin,committed_values)
                        dict.__setitem__(registry,id(value),committed_row)
                        dict.__setitem__(issued_registry,id(value),(row[0],row[1],committed_row,id(committed_values)))
                except BaseException:
                    # This can confirm only our exact primitive transition; a
                    # changed list/map/field is uncertain and is never retried.
                    current=tuple(snapshot[1])
                    safe=(len(current) in (len(before),len(before)+1)
                        and all(item is expected for item,expected in zip(current,before))
                        and (len(current)==len(before) or current[-1] is outcome)
                        and all(type(dict.get(result_dict,name)) in (type(counters[name]),type(updates[name]))
                            and dict.get(result_dict,name) in (counters[name],updates[name]) for name in updates)
                        and (data is None or dict.get(data,map_key) is fixed[2] or dict.get(data,map_key) is outcome))
                    if safe:
                        list.__setitem__(snapshot[1],slice(None),before)
                        for name,count in counters.items():dict.__setitem__(result_dict,name,count)
                        if data is not None:
                            if old_alias[0]:dict.__setitem__(data,map_key,old_alias[1])
                            else:dict.pop(data,map_key,None)
                        aborted_values=(fixed,'aborted',False)
                        with state_lock:
                            MemberDescriptorType.__set__(_PIN_LAYOUT[4][0],pin,aborted_values)
                            aborted_row=(row[0],row[1],(id(fixed),'aborted',False,*row[2][3:]),row[3])
                            dict.__setitem__(registry,id(value),aborted_row)
                            dict.__setitem__(issued_registry,id(value),(row[0],row[1],aborted_row,id(aborted_values)))
                    raise
        finally:
            if map_lock is not None:g._OriginalLockType.release(map_lock)
    return True


def publish_original_panel_publication(value,config,result,outcome,acknowledgement,gap,reviewed_outcomes,collector):
    if value is None:return None
    (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_frame') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(config,result,outcome,gap)
    fixed=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_live') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)[0]
    if (fixed[0] is not config or fixed[1] is not result or fixed[2] is not outcome
            or fixed[5] is not acknowledgement or fixed[7] is not reviewed_outcomes
            or g._g_builtin_pin(gap)!=g._g_builtin_pin(fixed[6])):
        raise ValueError('original_panel_publication_arguments_changed')
    try:
        (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_canonical_once') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,outcome,acknowledgement)
    except Exception as error:
        if g._protected(error):raise
        if (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)[1]!='aborted':
            (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_transition') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,'unavailable');(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_persist') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
            raise
        if not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_persist') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value):raise
        projection=_CUSTODY[13]
        if not g._original_scalar_function_binding_current(projection,None):
            raise ValueError('original_panel_retry_projection_producer_changed')
        token=_ACTIVE.set(value)
        try:
            retried=projection[2](outcome,value)
        finally:
            _ACTIVE.reset(token)
        # Original collector/G writer owns the new entry/commit/ACK. Never reuse
        # ACK1, clone its journal row, or call a model for publication retry.
        next_ack=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_collector_ack') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(collector,config,retried,gap)
        validator=_CUSTODY[9]
        if not g._original_scalar_function_binding_current(validator,None):
            raise ValueError('original_panel_retry_ACK_validator_changed')
        if not validator[2](next_ack,retried,gap,target_path=config.target_path,source_scope=retried.review_input_scope):
            raise ValueError('original_panel_retry_new_ACK_unavailable') from error
        # Retry still runs in this actual original processor frame. The new
        # attempt receives original immutable fixed fields, not a DTO issuer.
        next_value=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_begin_retry_attempt') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,retried,next_ack)
        (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_canonical_once') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(next_value,retried,next_ack)
        (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_persist') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(next_value)
        return retried,next_ack
    (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_persist') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    return outcome,acknowledgement


def _begin_retry_attempt(aborted,outcome,acknowledgement):
    caller=sys._getframe(1)
    binding=g._PANEL_PUBLICATION_LOOKUP_BINDING
    if (binding is not g._PANEL_PUBLICATION_ORIGINAL_BINDING
            or not g._original_scalar_function_binding_current(binding,None)
            or binding[2]('_begin_retry_attempt').__code__ is not sys._getframe().f_code
            or not any(label in ('publish_original_panel_publication',) and code is caller.f_code
                for label,code in _CUSTODY[18]) or caller.f_globals is not globals()):
        raise ValueError('original_panel_publication_writer_not_original')
    parent,state,persisted,_=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_live') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(aborted)
    if state!='aborted' or persisted is not True:
        raise ValueError('original_panel_retry_abort_not_persisted')
    ticket=g._ticket(outcome)
    committed=g.require_original_completion_or_publication(outcome)
    descriptor=g._g_read(ticket,'descriptor')
    g._g_builtin_pin(descriptor)
    if (g._g_read(ticket,'epoch') is not parent[10]
            or g._g_read(g._g_read(committed,'pending'),'entry') is not acknowledgement
            or type(descriptor) is not dict
            or g._g_builtin_pin(descriptor['predecessor_commit'])!=g._g_builtin_pin(parent[13])
            or type(descriptor['new_spend_usd']) not in (int,float) or descriptor['new_spend_usd']!=0):
        raise ValueError('original_panel_retry_not_fresh_dependency')
    fixed=(*parent[:2],outcome,ticket,committed,acknowledgement,
        parent[6],parent[7],parent[8],g._g_read(ticket,'material'),parent[10],parent[11],(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('uuid4') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))().hex,
        parent[13],parent[14])
    value=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_construct_g_record') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(_ATTEMPT_LAYOUT,{'fixed':fixed,'_pin':None})
    pin=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_construct_g_record') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(_PIN_LAYOUT,{'values':(fixed,'pending',False)})
    MemberDescriptorType.__set__(_ATTEMPT_LAYOUT[4][1],value,pin)
    issued_values=MemberDescriptorType.__get__(_PIN_LAYOUT[4][0],pin,_Pin)
    with _LOCK:
        if (len(_ATTEMPTS)>=4096 or type(_ATTEMPT_PINS) is not dict or len(_ATTEMPT_PINS)>=4096
                or any(type(key) is not int for key in dict.keys(_ATTEMPT_PINS))
                or any(type(key) is not int for key in dict.keys(_ATTEMPTS))):
            raise ValueError('original_panel_retry_private_bound')
        row=(ref(value),ref(pin),(id(fixed),'pending',False,g._g_builtin_pin(fixed[6]),tuple(id(item) for item in fixed),g._g_builtin_pin(fixed[13])),ref(g._g_read(parent[10],'runtime')))
        dict.__setitem__(_ATTEMPTS,id(value),row)
        dict.__setitem__(_ATTEMPT_PINS,id(value),(row[0],row[1],row,id(issued_values)))
    history=g._g_read(parent[10],'generation_history')
    if type(history) is not tuple or len(history)>32:raise ValueError('original_panel_retry_history_bound')
    g._g_write(parent[10],'generation_history',(*history,value))
    data,lock,layout,old_alias,key=parent[8]
    if not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_map_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(parent[7],data,lock,layout):
        raise ValueError('original_panel_retry_alias_storage_changed')
    if lock is not None and not g._OriginalLockType.acquire(lock,False):
        raise ValueError('original_panel_retry_alias_busy')
    try:
        if data is not None:
            if (not (not [_k for _k in list(dict.keys(data)) if type(_k) is not str])
                    or (key in data) is not old_alias[0] or dict.get(data,key) is not old_alias[1]):
                raise ValueError('original_panel_retry_alias_newer')
            dict.__setitem__(data,key,outcome)
    finally:
        if lock is not None:g._OriginalLockType.release(lock)
    (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_persist') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    return value


def _definition_bindings():
    namespace=globals()
    functions=tuple((name,value,value.__code__,value.__defaults__,value.__kwdefaults__,
        None if value.__kwdefaults__ is None else tuple(dict.items(value.__kwdefaults__)))
        for name,value in tuple(dict.items(namespace)) if type(value) is FunctionType)
    constants=tuple((name,namespace[name]) for name in (
        'g','_LOCK','_ATTEMPTS','_ATTEMPT_PINS','_ACTIVE','_CUSTODY','_ACTION','_ROLE','_COUNTERS',
        '_Attempt','_Pin','_ATTEMPT_LAYOUT','_PIN_LAYOUT','MemberDescriptorType','GetSetDescriptorType','ref','_ORIGINAL_IMPORTS','isfinite'))
    def selected(name):
        if (type(name) is not str or len(namespace)>4096
                or not (not [_k for _k in list(dict.keys(namespace)) if type(_k) is not str])):
            raise ValueError('original_panel_publication_namespace_changed')
        if any(dict.get(namespace,label) is not original for label,original in constants):
            raise ValueError('original_panel_publication_custody_binding_changed')
        for label,fn,code,defaults,keywords,keyword_items in functions:
            if (dict.get(namespace,label) is not fn or fn.__code__ is not code
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords):
                raise ValueError('original_panel_publication_definition_changed')
            if keywords is not None and (type(keywords) is not dict
                    or len(keywords)!=len(keyword_items)
                    or not (not [_k for _k in list(dict.keys(keywords)) if type(_k) is not str])
                    or any(dict.get(keywords,key) is not value for key,value in keyword_items)):
                raise ValueError('original_panel_publication_keyword_metadata_changed')
        for label,fn,_,_,_,_ in functions:
            if label==name:return fn
        raise ValueError('original_panel_publication_function_unenrolled')
    return selected


def seal_original_panel_publication():
    global _CUSTODY
    from . import orchestrator as orch
    from . import ordinary_generation_transition as generation
    from .knowledge_runtime import AuditKnowledgeRuntime
    from . import original_panel_handoff as panel
    from . import collector as original_collector
    from . import record
    from .assessment_publication import AssessmentOwners
    from .primary_review_input import PrimaryReviewInput
    from . import assessment_publication as original_assessment
    owner_namespace=vars(original_assessment)
    if (type(owner_namespace) is not dict
            or not (not [_k for _k in list(dict.keys(owner_namespace)) if type(_k) is not str])):
        raise ValueError('original_panel_publication_owner_namespace')
    owner_lock=dict.get(owner_namespace,'_RUN_OWNER_LOCK')
    if type(owner_lock) is not g._OriginalRLockType:
        raise ValueError('original_panel_publication_owner_lock_definition')
    def binding(namespace,name):
        fn=dict.get(namespace,name)
        return namespace,name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__
    cls=original_collector.Collector
    methods=tuple((name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__,
        None if fn.__kwdefaults__ is None else tuple(dict.items(fn.__kwdefaults__)))
        for name,fn in type.__getattribute__(cls,'__dict__').items() if type(fn) is FunctionType)
    collector_custody=(cls,_capture_g_layout(cls,('out_dir','target_path','run_id',
        '_log_entries','_domain_model_hash','source_roots')),methods)
    frame=sys._getframe(1)
    if (_CUSTODY is not None or frame.f_code.co_name!='<module>'
            or frame.f_globals is not vars(orch)):
        raise ValueError('original_panel_publication_not_definition_enrollment')
    result_layout=g._RESULT_LAYOUT
    if result_layout[3] is None:raise ValueError('original_panel_publication_result_not_original_dict')
    map_type=orch._LockedOutcomes
    from core.coverage.ordinary_commit import _ABSENT
    _CUSTODY=(vars(orch),map_type,_capture_g_layout(map_type,('_data','_lock')),
        result_layout[3],orch._initial_review_replacement,
        generation._install_original_panel_retry.__code__,vars(generation),_ABSENT,
        binding(vars(orch),'_commit_outcome'),binding(vars(orch),'_initial_publication_acknowledged'),AuditKnowledgeRuntime,
        panel.record_original_panel_adoption.__code__,vars(panel),
        binding(vars(generation),'_install_original_panel_retry'),collector_custody,
        binding(vars(record),'append_audit_log'),binding(vars(record),'load_verified_audit_log'),
        g._LAYOUTS[orch._InitialReviewReplacement],
        tuple((fn.__name__,fn.__code__) for fn in (begin_original_panel_publication,
            publish_original_panel_publication,_persist,_transition,_canonical_once,_begin_retry_attempt)),
        (generation._Postprocessing,generation._ScopedPin,generation._LAYOUTS[generation._Postprocessing],
            generation._LAYOUTS[generation._ScopedPin]),
        binding(vars(g),'original_processing_return'),
        binding(vars(orch),'_retain_initial_publication_failure'),
        _capture_g_layout(AssessmentOwners,('primary_processing',)),
        _capture_g_layout(AssessmentOwners,('current','active','primary_processing')),
        _capture_g_layout(PrimaryReviewInput,('owner',)),(owner_namespace,owner_lock),
        (vars(panel),tuple(dict.get(vars(panel),name) for name in (
            '_PARTICIPANTS','_MEMBERS','_MEMBER_PINS','_SESSIONS','_SESSION_PINS'))),
        (vars(generation),generation._LOCK,generation._POSTPROCESSING,generation._LAYOUTS,
            tuple((name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__,fn.__closure__,
                None if fn.__closure__ is None else tuple(cell.cell_contents for cell in fn.__closure__))
                for name,fn in tuple(dict.items(vars(generation)))
                if type(fn) is FunctionType and fn.__globals__ is vars(generation)),
            g._LAYOUTS[g._Processing],generation._POSTPROCESSING_ISSUANCE))
    getter=_definition_bindings()
    globals()['_original_bound']=getter
    g.register_original_panel_publication(getter,vars(orch))
    return getter


def record_original_adoption(outcome,acknowledgement,gap,result):
    frame=sys._getframe(1)
    if (frame.f_code is not _CUSTODY[11] or frame.f_globals is not _CUSTODY[12]
            or any(frame.f_locals.get(name) is not item for name,item in (
                ('outcome',outcome),('acknowledgement',acknowledgement),('gap',gap),('result',result)))):
        raise ValueError('original_panel_canonical_history_not_original_adoption')
    committed=g.require_original_completion_or_publication(outcome)
    ticket=g._ticket(outcome)
    snapshot=g._reasoned_result_snapshot(result)
    if snapshot is None:return None
    descriptor=g._g_read(ticket,'descriptor');site=tuple(descriptor['occurrence'])
    if [pointer for pointer,occurrence in snapshot[2] if occurrence==site]!=[id(outcome)]:return None
    # A previously persisted same-call attempt already records this exact ACK.
    with _LOCK:
        rows=tuple(dict.values(_ATTEMPTS))
    for row in rows:
        if type(row) is tuple and len(row)==4 and type(row[0]) is ref:
            value=row[0]()
            if value is not None:
                fixed,state,persisted,_=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
                if fixed[1] is result and fixed[2] is outcome and state=='committed' and persisted:
                    return None
    payload={'action':_ACTION,'role':_ROLE,'schema_version':1,'attempt_id':(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('uuid4') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))().hex,
        'state':'committed','occurrence':list(site),'generation':descriptor['pass_id'],
        'commit_id':descriptor['commit_id'],'signed_row_sha256':g._g_read(committed,'digest'),
        'descriptor':g._g_clone_data(descriptor),'authoritative':False}
    writer=_CUSTODY[15]
    if not g._original_scalar_function_binding_current(writer,(('expected_data_home',None),)):
        raise ValueError('original_panel_publication_history_writer_changed')
    writer[2](g._g_read(committed,'root'),payload)
    return None


def load_publication_history(out_dir):
    """Bounded signed advisory decisions; no live/grade/retry capability."""
    from .record import load_verified_audit_log
    from core.coverage import journal
    from core.coverage.ordinary_commit import KEY,descriptor,signed_row_sha256,_raw_snapshot
    loaded=journal.load_entries_checked(out_dir,fresh=True)
    admitted={}
    for entry in loaded.entries:
        value=descriptor(entry)
        if value is not None:admitted[value['commit_id']]=(value,signed_row_sha256(_raw_snapshot(entry)))
    groups={};invalid=0;omitted=0
    for raw in load_verified_audit_log(out_dir):
        if type(raw) is not dict or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str]):continue
        if raw.get('action')!=_ACTION:continue
        value={key:item for key,item in dict.items(raw) if key!='integrity'}
        try:g._g_builtin_pin(value)
        except (ValueError,TypeError):
            invalid+=1;continue
        required={'action','role','schema_version','attempt_id','state','occurrence','generation',
            'commit_id','signed_row_sha256','descriptor','authoritative'}
        if (set(value)!=required or value['role']!=_ROLE or type(value['schema_version']) is not int
                or value['schema_version']!=1 or value['authoritative'] is not False
                or type(value['state']) is not str or value['state'] not in ('pending','aborted','committed','unavailable')
                or any(type(value[name]) is not str or len(value[name])!=size
                    or any(char not in '0123456789abcdef' for char in value[name])
                    for name,size in (('attempt_id',32),('commit_id',32)))
                or not (type(value['signed_row_sha256']) is str and len(value['signed_row_sha256'])==64
                    and all(char in '0123456789abcdef' for char in value['signed_row_sha256'])
                    or value['signed_row_sha256'] is None and value['state'] in ('pending','unavailable'))):
            invalid+=1;continue
        occurrence=value['occurrence']
        if (type(occurrence) is not list or len(occurrence)!=3
                or any(type(part) is not str or not 0<len(part)<=4096 for part in occurrence[:2])
                or type(occurrence[2]) is not int or occurrence[2]<1):
            invalid+=1;continue
        parsed=descriptor({'file':occurrence[0],'function':occurrence[1],'line_start':occurrence[2],
            'review_claims':{'version':1,'role':'review-history-only',KEY:value['descriptor']}})
        if (parsed is None or parsed['commit_id']!=value['commit_id']
                or parsed['pass_id']!=value['generation'] or parsed['occurrence']!=value['occurrence']):
            invalid+=1;continue
        key=value['attempt_id']
        if key not in groups:
            if len(groups)>=64:omitted+=1;continue
            groups[key]=[]
        groups[key].append(value)
        if len(groups[key])>8:groups[key]=groups[key][-8:];omitted+=1
    records=[]
    for identity,rows in groups.items():
        first=rows[0];binding=g._g_builtin_pin({key:item for key,item in first.items() if key!='state'})
        if any(g._g_builtin_pin({key:item for key,item in row.items() if key!='state'})!=binding for row in rows):
            state='conflict'
        else:
            terminal={row['state'] for row in rows if row['state']!='pending'}
            state=next(iter(terminal)) if len(terminal)==1 else 'conflict' if terminal else 'pending'
        actual=admitted.get(first['commit_id'])
        if state!='conflict' and (actual is None or actual[1]!=first['signed_row_sha256']
                or g._g_builtin_pin(actual[0])!=g._g_builtin_pin(first['descriptor'])):
            state='pending' if state=='pending' else 'unavailable'
        records.append({key:first[key] for key in ('attempt_id','occurrence','generation','commit_id','signed_row_sha256')}
            | {'state':state,'authoritative':False,
                'descriptor':g._g_clone_data(first['descriptor'])})
    # An aborted write is not a completed canonical publication. Only an
    # admitted, committed original retry with this EXACT predecessor packet
    # resolves its availability; another successful site/attempt cannot do so.
    unresolved_abort=False
    for aborted in records:
        if aborted['state']!='aborted':continue
        resolved=False
        for successor in records:
            if successor['state']!='committed':continue
            candidate=successor['descriptor']
            dependency=candidate['predecessor_commit']
            if (candidate['disposition']=='actual-original-panel-publication-retry'
                    and candidate['new_spend_usd']==0
                    and successor['commit_id']!=aborted['commit_id']
                    and successor['occurrence']==aborted['occurrence']
                    and type(dependency) is dict
                    and dependency['row_sha256']==aborted['signed_row_sha256']
                    and g._g_builtin_pin(dependency['descriptor'])==g._g_builtin_pin(aborted['descriptor'])
                    and g._g_builtin_pin(candidate['contributors'])==g._g_builtin_pin(aborted['descriptor']['contributors'])):
                resolved=True
                break
        if not resolved:unresolved_abort=True
    return {'role':_ROLE,'authoritative':False,'records':records,'invalid_records':invalid,
        'omitted_records':omitted,'publication_unavailable':invalid>0 or omitted>0 or unresolved_abort
            or any(row['state'] in ('pending','unavailable','conflict') for row in records)}


def _original_collector_ack(collector,config,outcome,gap):
    if collector is None:
        binding=_CUSTODY[8]
        if not g._original_scalar_function_binding_current(binding,(('batch',False),)):
            raise ValueError('original_panel_retry_commit_producer_changed')
        return binding[2](config,outcome,gap)
    cls,layout,methods=_CUSTODY[14]
    if type(collector) is not cls:
        raise ValueError('original_panel_retry_collector_not_original')
    (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(collector,layout)
    raw=GetSetDescriptorType.__get__(layout[3],collector,cls)
    domain=dict.get(raw,'_domain_model_hash') if type(raw) is dict and (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str]) else False
    if domain is not None and type(domain) is not str:
        raise ValueError('original_panel_retry_collector_hash_DATA_changed')
    if type(raw) is not dict or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str]):
        raise ValueError('original_panel_retry_collector_storage')
    selected=None
    for name,fn,code,defaults,keywords,items in methods:
        if (name in raw or type.__getattribute__(cls,'__dict__').get(name) is not fn
                or fn.__code__ is not code or fn.__defaults__ is not defaults
                or fn.__kwdefaults__ is not keywords):
            raise ValueError('original_panel_retry_collector_definition_changed')
        if keywords is not None and (type(keywords) is not dict or len(keywords)!=len(items)
                or not (not [_k for _k in list(dict.keys(keywords)) if type(_k) is not str])
                or any(dict.get(keywords,key) is not item for key,item in items)):
            raise ValueError('original_panel_retry_collector_metadata_changed')
        if name=='_append_journal_entry':selected=fn
    if selected is None:raise ValueError('original_panel_retry_collector_append_missing')
    # Only the actual new journal/G acknowledgement is repeated. Optional
    # grading/SAGE/audit telemetry and chain/taint/constraints do not replay.
    return selected(collector,outcome,gap)


def _issued_nonretry_postprocessing(record, ticket=None):
    """Original shared-envelope dispatch, before interpreting retry markers."""
    namespace,lock,registry,layouts,functions,ticket_layout,issuances=_CUSTODY[27]
    if not (type(namespace) is dict and all((type(key) is str for key in dict.keys(namespace))) and (dict.get(namespace, '_LOCK') is lock) and (dict.get(namespace, '_POSTPROCESSING') is registry) and (dict.get(namespace, '_POSTPROCESSING_ISSUANCE') is issuances) and ((type(issuances) is dict and len(issuances) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(issuances)))) and (type(registry) is dict and len(registry) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(registry))))) and (dict.get(namespace, '_LAYOUTS') is layouts) and (type(registry) is dict) and (type(layouts) is dict) and all((type(fn) is FunctionType and dict.get(namespace, name) is fn and (fn.__globals__ is namespace) and (fn.__code__ is code) and (fn.__defaults__ is defaults) and (fn.__kwdefaults__ is keywords) and (fn.__closure__ is closure) and (closure is None or (len(closure) == len(cells) and all((cell.cell_contents is value for cell, value in zip(closure, cells))))) for name, fn, code, defaults, keywords, closure, cells in functions))):raise ValueError('original_panel_postprocessing_definition_changed')
    cls,pin_cls,layout,pin_layout=_CUSTODY[19]
    if type(record) is not cls:return False
    # Retained original C descriptors capture the actual entry objects before
    # the last Python reader. They are repeated after RETURN, never rebaselined.
    before=tuple(MemberDescriptorType.__get__(slot,record,cls) for slot in layout[4])
    pin=before[layout[1].index('_pin')]
    if type(pin) is not pin_cls:return False
    held=MemberDescriptorType.__get__(pin_layout[4][0],pin,pin_cls)
    if type(held) is not tuple or not held or type(held[0]) is not ref:return False
    original_ticket=held[0]()
    if type(original_ticket) is not ticket_layout[0]:return False
    ticket_before=tuple(MemberDescriptorType.__get__(slot,original_ticket,ticket_layout[0])
        for slot in ticket_layout[4])
    entry=dict.get(registry,id(original_ticket))
    issuance=dict.get(issuances,id(original_ticket))
    # Independent original issuance kind survives malformed pin contents.
    # Classify only exact issued ticket/record/pin references, never mutable
    # record.binary/differential DATA or the pin tuple's apparent arity.
    issued_kind = None
    if (type(entry) is tuple and len(entry) == 4
            and type(entry[0]) is ref and entry[0]() is original_ticket
            and type(entry[1]) is ref and entry[1]() is record
            and type(issuance) is tuple and len(issuance) == 4
            and all(type(pointer) is ref for pointer in issuance[:3])
            and issuance[0]() is original_ticket and issuance[1]() is record
            and issuance[2]() is pin and type(issuance[3]) is str
            and issuance[3] in ('scalar', 'binary', 'differential', 'retry')
            and ticket_before[ticket_layout[1].index('postprocessing')] is record):
        issued_kind = issuance[3]
    reader=next(fn for name,fn,*_ in functions if name=='original_issued_nonretry_postprocessing')
    if not (type(namespace) is dict and all((type(key) is str for key in dict.keys(namespace))) and (dict.get(namespace, '_LOCK') is lock) and (dict.get(namespace, '_POSTPROCESSING') is registry) and (dict.get(namespace, '_POSTPROCESSING_ISSUANCE') is issuances) and ((type(issuances) is dict and len(issuances) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(issuances)))) and (type(registry) is dict and len(registry) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(registry))))) and (dict.get(namespace, '_LAYOUTS') is layouts) and (type(registry) is dict) and (type(layouts) is dict) and all((type(fn) is FunctionType and dict.get(namespace, name) is fn and (fn.__globals__ is namespace) and (fn.__code__ is code) and (fn.__defaults__ is defaults) and (fn.__kwdefaults__ is keywords) and (fn.__closure__ is closure) and (closure is None or (len(closure) == len(cells) and all((cell.cell_contents is value for cell, value in zip(closure, cells))))) for name, fn, code, defaults, keywords, closure, cells in functions))):raise ValueError('original_panel_postprocessing_definition_changed')
    result=reader(record,ticket)
    if not (type(namespace) is dict and all((type(key) is str for key in dict.keys(namespace))) and (dict.get(namespace, '_LOCK') is lock) and (dict.get(namespace, '_POSTPROCESSING') is registry) and (dict.get(namespace, '_POSTPROCESSING_ISSUANCE') is issuances) and ((type(issuances) is dict and len(issuances) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(issuances)))) and (type(registry) is dict and len(registry) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(registry))))) and (dict.get(namespace, '_LAYOUTS') is layouts) and (type(registry) is dict) and (type(layouts) is dict) and all((type(fn) is FunctionType and dict.get(namespace, name) is fn and (fn.__globals__ is namespace) and (fn.__code__ is code) and (fn.__defaults__ is defaults) and (fn.__kwdefaults__ is keywords) and (fn.__closure__ is closure) and (closure is None or (len(closure) == len(cells) and all((cell.cell_contents is value for cell, value in zip(closure, cells))))) for name, fn, code, defaults, keywords, closure, cells in functions))):raise ValueError('original_panel_postprocessing_definition_changed')
    unchanged = (dict.get(registry,id(original_ticket)) is entry
        and dict.get(issuances,id(original_ticket)) is issuance
        and all(MemberDescriptorType.__get__(slot,record,cls) is value
            for slot,value in zip(layout[4],before))
        and MemberDescriptorType.__get__(pin_layout[4][0],pin,pin_cls) is held
        and all(MemberDescriptorType.__get__(slot,original_ticket,ticket_layout[0]) is value
            for slot,value in zip(ticket_layout[4],ticket_before))
        and all(type.__getattribute__(kind,'__mro__') is original[2]
            and all(type.__getattribute__(kind,'__dict__').get(name) is slot
                for name,slot in zip(original[1],original[4]))
            for kind,original in ((cls,layout),(pin_cls,pin_layout),(ticket_layout[0],ticket_layout))))
    if not unchanged:
        raise ValueError('original_panel_postprocessing_reader_snapshot_changed')
    if result is not True and issued_kind in ('scalar', 'binary', 'differential'):
        raise ValueError('original_panel_issued_nonretry_postprocessing_invalid')
    # A genuine retry's False result still reaches the original retry reader.
    # A genuinely issued historical scalar6 remains accepted only by True.
    return result is True


def original_retry_record_current(record):
    if record is None:return None
    if (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_issued_nonretry_postprocessing') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(record):return None
    cls,pin_cls,layout,pin_layout=_CUSTODY[19]
    if type(record) is not cls:return False
    values=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(record,layout)
    pin=values['_pin']
    if type(pin) is not pin_cls:return False
    held=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(pin,pin_layout)['values']
    if type(held) is not tuple or len(held) not in (6,7):return False
    if len(held)==6:return False
    marker=held[6]
    # Valid original nonretry records returned above through issuance checks.
    # Every remaining record must retain the actual original retry marker.
    if values['binary'] is not None:
        return False
    if (type(marker) is not tuple or len(marker)!=2 or type(marker[0]) is not str
            or marker[0]!='original-panel-publication-retry' or type(marker[1]) is not ref):return False
    aborted=marker[1]()
    if not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_abort_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(aborted,physical=False):return False
    ticket=held[0]()
    if ticket is None:return False
    stage=g._g_read(ticket,'stage')
    if type(stage) is not str:return False
    outcome=values['outcome']
    if stage=='processing':return True  # Exact original G entry/descriptor hooks verify the copied body.
    descriptor=g._g_read(ticket,'descriptor')
    if type(descriptor) is not dict:return False
    g._g_builtin_pin(descriptor)
    return (stage in ('processed','writing','committed','acknowledged')
        and g._ticket(outcome) is ticket
        and descriptor['disposition']=='actual-original-panel-publication-retry'
        and g._g_builtin_pin(descriptor['predecessor_commit'])==g._g_builtin_pin((g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(aborted)[0][13])
        and g._same_material(outcome,g._g_read(ticket,'material')))


def _original_retry_material(value):
    fixed,state,persisted,_=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_live') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    if state!='aborted' or persisted is not True:
        raise ValueError('original_panel_retry_material_without_abort')
    old=fixed[9]
    # Validate the entire immutable original pin before inspecting tags. No
    # constructor snapshot or latest candidate can become the next baseline.
    g._pin_tree(old[4])
    from core.coverage.ordinary_commit import KEY
    fields=[];removed=False
    for name,pin in old[4]:
        if name=='review_result':
            if type(pin) is not tuple or len(pin)!=2 or pin[0] is not dict:
                raise ValueError('original_panel_retry_original_review_pin')
            review=[]
            for field,child in pin[1]:
                if field=='review_claims':
                    if type(child) is not tuple or len(child)!=2 or child[0] is not dict:
                        raise ValueError('original_panel_retry_original_history_pin')
                    history=[]
                    for key,item in child[1]:
                        if key==KEY:removed=True
                        else:history.append((key,item))
                    child=(dict,tuple(history))
                review.append((field,child))
            pin=(dict,tuple(review))
        fields.append((name,pin))
    if not removed:raise ValueError('original_panel_retry_original_descriptor_absent')
    return old[:4]+(tuple(fields),)


def _original_retry_cap(ticket):
    record=g._g_read(ticket,'postprocessing')
    if record is None:return None
    if (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_issued_nonretry_postprocessing') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(record,ticket):return None
    cls,pin_cls,layout,pin_layout=_CUSTODY[19]
    if type(record) is not cls:return None
    values=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(record,layout)
    pin=values['_pin']
    if type(pin) is not pin_cls:return None
    held=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(pin,pin_layout)['values']
    if type(held) is not tuple or len(held) not in (6,7):raise ValueError('original_panel_retry_record_shape')
    if len(held)==6:raise ValueError('original_panel_retry_record_shape')
    marker=held[6]
    # Valid original nonretry records returned above through issuance checks.
    # Raw marker/binary DATA cannot downgrade an invalid retry to nonretry.
    if values['binary'] is not None:
        raise ValueError('original_panel_retry_record_marker')
    if (type(marker) is not tuple or len(marker)!=2 or type(marker[0]) is not str
            or marker[0]!='original-panel-publication-retry' or type(marker[1]) is not ref):
        raise ValueError('original_panel_retry_record_marker')
    value=marker[1]()
    if not (g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_abort_current') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value,physical=False):raise ValueError('original_panel_retry_abort_changed')
    return value


def verify_original_retry_entry(ticket,outcome,entry_material):
    value=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_retry_cap') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(ticket)
    if value is None:return None
    frame=sys._getframe(1);binding=_CUSTODY[20]
    if (not g._original_scalar_function_binding_current(binding,None)
            or frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or frame.f_locals.get('ticket') is not ticket or frame.f_locals.get('outcome') is not outcome
            or frame.f_locals.get('entry_material') is not entry_material
            or frame.f_back.f_code is not _CUSTODY[5] or frame.f_back.f_globals is not _CUSTODY[6]
            or _ACTIVE.get() is not value):
        raise ValueError('original_panel_retry_entry_not_original_G_producer')
    expected=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_retry_material') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    if (g._pin_tree(entry_material[4])!=g._pin_tree(expected[4])
            or any(a is not b for a,b in zip(entry_material[1:4],expected[1:4]))
            or not g._same_material(outcome,expected)):
        raise ValueError('original_panel_retry_constructor_material_changed')
    return None


def verify_original_retry_descriptor(ticket,outcome,entry_material,descriptor,complete):
    value=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_retry_cap') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(ticket)
    if value is None:return None
    frame=sys._getframe(1);binding=_CUSTODY[20]
    if (not g._original_scalar_function_binding_current(binding,None)
            or frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or any(frame.f_locals.get(name) is not item for name,item in (
                ('ticket',ticket),('outcome',outcome),('entry_material',entry_material),('value',descriptor),('complete',complete)))
            or frame.f_back.f_code is not _CUSTODY[5] or _ACTIVE.get() is not value):
        raise ValueError('original_panel_retry_descriptor_not_original_G_producer')
    fixed=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)[0];old=fixed[13]['descriptor']
    g._g_builtin_pin(descriptor)
    changed={'commit_id','disposition','predecessor_commit','new_spend_usd','processed_material'}
    if (type(descriptor) is not dict or set(descriptor)!=set(old)
            or type(descriptor['commit_id']) is not str or len(descriptor['commit_id'])!=32
            or any(char not in '0123456789abcdef' for char in descriptor['commit_id'])
            or descriptor['commit_id']==old['commit_id']
            or descriptor['disposition']!='actual-original-panel-publication-retry'
            or type(descriptor['new_spend_usd']) not in (int,float) or descriptor['new_spend_usd']!=0
            or descriptor['processed_material']!=entry_material[0]
            or g._g_builtin_pin(descriptor['predecessor_commit'])!=g._g_builtin_pin(fixed[13])
            or any(g._g_builtin_pin(descriptor[key])!=g._g_builtin_pin(item)
                for key,item in old.items() if key not in changed)):
        raise ValueError('original_panel_retry_dependency_or_invoice_changed')
    expected=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_original_retry_material') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    from core.coverage.ordinary_commit import KEY
    fields=[]
    for name,pin in expected[4]:
        if name=='review_result':
            review=[]
            for field,child in pin[1]:
                if field=='review_claims':child=(dict,tuple(sorted((*child[1],(KEY,g._g_builtin_pin(descriptor))))))
                review.append((field,child))
            pin=(dict,tuple(review))
        fields.append((name,pin))
    final=expected[:4]+(tuple(fields),)
    if (g._pin_tree(complete[4])!=g._pin_tree(final[4])
            or any(a is not b for a,b in zip(complete[1:4],final[1:4]))
            or not g._same_material(outcome,final)):
        raise ValueError('original_panel_retry_processed_material_changed')
    return None


def record_original_publication_failure(result,config,outcome,gap):
    """Original failed writer emits unavailable DATA, never an ACK or retry."""
    frame=sys._getframe(1);original=_CUSTODY[21]
    if (not g._original_scalar_function_binding_current(original,None)
            or frame.f_code is not original[3] or frame.f_globals is not original[0]
            or any(frame.f_locals.get(name) is not item for name,item in (
                ('result',result),('config',config),('outcome',outcome),('gap',gap)))):
        raise ValueError('original_panel_failed_publication_not_original')
    ticket=g._ticket(outcome)
    if ticket is None:return None
    lookup=g._PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(lookup,None):
        raise ValueError('original_panel_failed_publication_reader_changed')
    if not lookup[2]('original_panel_ticket')(ticket):return None
    epoch=g._g_read(ticket,'epoch');descriptor=g._g_read(ticket,'descriptor')
    storage=g._reasoned_storage_record(epoch)
    stage=g._g_read(ticket,'stage')
    if (storage is None or g._g_read(epoch,'config') is not config
            or g._g_read(epoch,'result') is not result
            or type(stage) is not str or stage not in ('processed','writing','committed')
            or type(descriptor) is not dict):return None
    # These primitive snapshots describe the real burned writer. They cannot
    # admit its row, repair its ticket, release a hold, or authorize a retry.
    g._g_builtin_pin(descriptor)
    owner=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(g._g_read(ticket,'receipt'),_CUSTODY[24])['owner']
    owned=g._reasoned_owner_data(owner)
    if owned is None or owned['registry'] is not storage[3]:return None
    registry=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read_g_fields') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(storage[3],_CUSTODY[22])['primary_processing']
    if (type(registry) is not dict or len(registry)>65536
            or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                or type(key[1]) is not str or type(key[2]) is not int for key in dict.keys(registry))):
        return None
    digest=None
    with storage[8],storage[7],g._LOCK:
        pending=dict.get(registry,owned['occurrence'])
        if pending is not None and g._pending_original(pending) and g._g_read(pending,'ticket') is ticket:
            actual=g._g_read(pending,'digest')
            if (type(actual) is str and len(actual)==64
                    and all(char in '0123456789abcdef' for char in actual)):
                digest=actual
    payload={'action':_ACTION,'role':_ROLE,'schema_version':1,'attempt_id':(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('uuid4') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))().hex,
        'state':'pending' if stage=='writing' and digest is not None else 'unavailable',
        'occurrence':list(owned['occurrence']),'generation':descriptor['pass_id'],
        'commit_id':descriptor['commit_id'],'signed_row_sha256':digest,
        'descriptor':g._g_clone_data(descriptor),'authoritative':False}
    writer=_CUSTODY[15]
    if not g._original_scalar_function_binding_current(writer,(('expected_data_home',None),)):
        raise ValueError('original_panel_failed_publication_writer_changed')
    writer[2](owned['out_dir'],payload)
    return None


def _disposition_rows_current(value,payload):
    """Exact own signed decision history; contradictory DATA grants no retry."""
    fixed,state,_,_=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_read') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    if (type(payload) is not dict or len(payload)>32
            or not (not [_k for _k in list(dict.keys(payload)) if type(_k) is not str])
            or payload.get('attempt_id')!=fixed[12]
            or payload.get('state')!=state):return False
    # _payload derives this binding from original ticket/ACK custody. A caller
    # cannot supply a different row as a durable-abort credential.
    original=(g._PANEL_PUBLICATION_LOOKUP_BINDING[2]('_payload') if (g._PANEL_PUBLICATION_LOOKUP_BINDING is g._PANEL_PUBLICATION_ORIGINAL_BINDING and g._original_scalar_function_binding_current(g._PANEL_PUBLICATION_LOOKUP_BINDING,None)) else (_ for _ in ()).throw(ValueError('original_panel_publication_internal_definition_changed')))(value)
    expected=g._g_builtin_pin(original)
    if g._g_builtin_pin(payload)!=expected:return False
    binding=_CUSTODY[16]
    if not g._original_scalar_function_binding_current(binding,None):return False
    rows=binding[2](g._reasoned_owner_data(fixed[14])['out_dir'])
    stable=g._g_builtin_pin({key:item for key,item in original.items() if key!='state'})
    count=0;matched=False
    for raw in rows:
        if type(raw) is not dict or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str]):return False
        if dict.get(raw,'action')!=_ACTION or dict.get(raw,'attempt_id')!=fixed[12]:continue
        count+=1
        if count>8:return False
        row={key:item for key,item in dict.items(raw) if key!='integrity'}
        if (set(row)!=set(original) or type(row.get('state')) is not str
                or row['state'] not in ('pending',state)
                or g._g_builtin_pin({key:item for key,item in row.items() if key!='state'})!=stable):
            return False
        if g._g_builtin_pin(row)==expected:matched=True
    return matched
