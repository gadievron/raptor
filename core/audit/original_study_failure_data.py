"""Original study failure history: independently issued DATA, never current G.

Only original source-study preparation and native return can enroll work. An
actual original main-thread exception may retain that exact known work and its
already committed predecessor. Neither decoded rows, copied handles, prior
status, public registry mirrors nor a budget string issue this family.
"""
from threading import RLock
from types import FunctionType, ModuleType, GetSetDescriptorType, MemberDescriptorType
from weakref import ref
import sys

from . import ordinary_primary_publication as g
from core.coverage.ordinary_commit import _read_g_fields

_SEAL = None


def _definition():
    lock = RLock()
    issued = {}
    returned = {}
    retained = {}
    receipts = {}
    input_layouts=None
    def access(action, key, row=None):
        nonlocal input_layouts
        frame = sys._getframe(1)
        if type(action) is not str or type(key) is not int:
            raise ValueError('original_study_failure_private_access_shape')
        allowed = {'seal-input-layouts':seal_original_study_failure_data,
            'input-layouts':capture_original_study_partial_terminal,
            'member-layouts':capture_original_study_partial_member,
            'enroll': capture_original_study_issuance,
            'return': capture_original_study_return, 'ACK': capture_original_study_ACK,
            'retain': retain_original_study_failure,
            'get-issued': capture_original_study_return,
            'member-issued': capture_original_study_partial_member,
            'member': capture_original_study_partial_member,
            'terminal-issued':capture_original_study_partial_terminal,
            'terminal-member':capture_original_study_partial_terminal,
            'partial-issued': capture_original_study_partial_failure,
            'partial-terminal': capture_original_study_partial_failure,
            'partial-billing': original_study_partial_known_billing, 'get-ACK': capture_original_study_ACK,
            'get-returned': retain_original_study_failure,
            'snapshot': original_study_failure_snapshot, 'verify': original_study_failure_snapshot}
        function = allowed.get(action)
        if (type(function) is not FunctionType or frame.f_code is not function.__code__
                or frame.f_globals is not globals() or type(key) is not int):
            raise ValueError('original_study_failure_private_access_not_original')
        if action=='seal-input-layouts':
            if input_layouts is not None:raise ValueError('original_study_input_layouts_already_sealed')
            input_layouts=row
            return None
        if action in ('input-layouts','member-layouts'):return input_layouts
        if action in ('retain','verify'):
            # Every delegated source/invoice/journal callback has returned.
            # The actual receipt CAS and final reader barrier use only original
            # C layouts, primitive comparisons and original locks below.
            if type(row) is not tuple or len(row)!=7:
                raise ValueError('original_study_failure_receipt_shape')
            issuance,actual_return,cause,result_snapshot,payload,event_pin,ack=row
            prior=issuance[3]();result=issuance[1]()
            result_type,result_storage,result_layout,outcome_layout,absent=issuance[14]
            scheduled=None
            for name,original in actual_return[6]:
                if name=='runtime_maps':scheduled=original[5]
            if type(scheduled) is not tuple or len(scheduled)!=10:
                raise ValueError('original_study_failure_final_schedule')
            views=((result,result_layout,None), (prior,outcome_layout,None), (issuance[0],_SEAL[5],None),
                *(view for view in scheduled[9] if view[1] is not None))
            if type(actual_return[4]) is tuple and actual_return[4] and actual_return[4][0]=='partial-native-prefix':
                views=(*views,*(view for entry in actual_return[4][7] for view in entry[4]),
                    *(view for entry in actual_return[4][1] for view in entry[6]))
            with result_snapshot[0],lock:
                for obj,layout,original_fields in views:
                    cls,names,mro,dictionary,slots,observed=layout
                    if type(obj) is not cls or type.__getattribute__(cls,'__mro__') is not mro:
                        raise ValueError('original_study_failure_final_layout')
                    for base,name,original in observed:
                        namespace=type.__getattribute__(base,'__dict__')
                        if any(type(key) is not str for key in namespace) or namespace.get(name,absent) is not original:
                            raise ValueError('original_study_failure_final_layout')
                    if original_fields is not None:
                        if dictionary is None:
                            for name,original in original_fields:
                                if MemberDescriptorType.__get__(slots[names.index(name)],obj,cls) is not original:
                                    raise ValueError('original_study_failure_final_packet_changed')
                        else:
                            fields=GetSetDescriptorType.__get__(dictionary,obj,cls)
                            if type(fields) is not dict or not frozenset(map(id,map(type,dict.keys(fields)))).issubset((id(str),)):
                                raise ValueError('original_study_failure_final_packet_changed')
                            if any(dict.get(fields,name,absent) is not original for name,original in original_fields):
                                raise ValueError('original_study_failure_final_packet_changed')
                result_raw=GetSetDescriptorType.__get__(result_storage,result,result_type)
                if (type(result_raw) is not dict or len(result_raw)>4096
                        or not frozenset(map(id,map(type,dict.keys(result_raw)))).issubset((id(str),))
                        or dict.get(result_raw,'_lock') is not result_snapshot[0]
                        or dict.get(result_raw,'outcomes') is not result_snapshot[1]):
                    raise ValueError('original_study_failure_final_result_storage')
                cls,names,mro,dictionary,slots,observed=outcome_layout
                raw=GetSetDescriptorType.__get__(dictionary,prior,cls)
                material=issuance[6]
                if (type(raw) is not dict or len(raw)>512 or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))
                        or dict.get(raw,'review_input_scope') is not material[1]
                        or dict.get(raw,'binary_publication_scope') is not material[2]
                        or dict.get(raw,'claim_refutations') is not material[3]):
                    raise ValueError('original_study_failure_final_prior')
                checks=[]
                for name,pin in material[4]:
                    actual=dict.get(raw,name,absent)
                    if type(actual) in (set,frozenset):
                        if len(actual)>256 or any(type(child) is not str for child in actual):
                            raise ValueError('original_study_failure_final_prior')
                        actual=sorted(actual)
                    checks.append((actual,pin))
                remaining=32768
                while checks:
                    remaining-=1
                    if remaining<0:raise ValueError('original_study_failure_final_prior_bound')
                    actual,pin=checks.pop();kind,original=pin
                    if type(actual) is not kind:raise ValueError('original_study_failure_final_prior')
                    if kind in (str,int,float,bool,type(None)):
                        if actual!=original:raise ValueError('original_study_failure_final_prior')
                    elif kind in (tuple,list):
                        if len(actual)!=len(original):raise ValueError('original_study_failure_final_prior')
                        checks.extend(zip(actual,original))
                    elif kind is dict:
                        if len(actual)!=len(original) or not frozenset(map(id,map(type,dict.keys(actual)))).issubset((id(str),)):
                            raise ValueError('original_study_failure_final_prior')
                        checks.extend((dict.get(actual,name,absent),child) for name,child in original)
                    else:raise ValueError('original_study_failure_final_prior')
                outcomes=result_snapshot[1]
                if type(outcomes) is not list or len(outcomes)>100000:
                    raise ValueError('original_study_failure_final_occurrence')
                selected=0
                for item in outcomes:
                    if type(item) is not cls:raise ValueError('original_study_failure_final_occurrence')
                    fields=GetSetDescriptorType.__get__(dictionary,item,cls)
                    if type(fields) is not dict or not frozenset(map(id,map(type,dict.keys(fields)))).issubset((id(str),)):
                        raise ValueError('original_study_failure_final_occurrence')
                    site=(dict.get(fields,'file'),dict.get(fields,'function'),dict.get(fields,'line'))
                    if type(site[0]) is not str or type(site[1]) is not str or type(site[2]) is not int:
                        raise ValueError('original_study_failure_final_occurrence')
                    if site==issuance[10]:
                        if item is not prior:raise ValueError('original_study_failure_final_occurrence')
                        selected+=1
                if selected!=1:raise ValueError('original_study_failure_final_occurrence')
                layout=_SEAL[5];cls,names,mro,dictionary,slots,observed=layout
                for name,original in (*actual_return[6],('outcome',actual_return[1]),
                        ('material',actual_return[2]),('billing',actual_return[3]),('historical_ack',ack)):
                    if MemberDescriptorType.__get__(slots[names.index(name)],issuance[0],cls) is not original:
                        raise ValueError('original_study_failure_final_work_changed')
                stage=MemberDescriptorType.__get__(slots[names.index('stage')],issuance[0],cls)
                if type(stage) is not str or stage not in ('returned','processing','retired'):
                    raise ValueError('original_study_failure_final_work_changed')
                if action=='verify':
                    if retained.get(key) is not row or receipts.get(id(row)) is not row:
                        return False
                    return True
                if key in retained:raise ValueError('original_study_failure_repeat_retention')
                retained[key]=row;receipts[id(row)]=row
                return row
        with lock:
            if action == 'enroll':
                if len(issued) >= 4096 or key in issued:
                    raise ValueError('original_study_failure_duplicate_issuance')
                issued[key] = row
                return row
            if action in ('member-issued','terminal-issued','partial-issued','partial-billing'):
                return issued.get(key),returned.get(key)
            if action == 'member':
                issuance,entry=row
                previous=returned.get(key)
                if issued.get(key) is not issuance or (previous is not None and (len(previous)!=4 or previous[1]!='partial-prefix')):
                    raise ValueError('original_study_partial_member_not_issued')
                prefix=() if previous is None else previous[2]
                if len(prefix)>=16 or any(item[0]==entry[0] for item in prefix):
                    raise ValueError('original_study_partial_member_duplicate')
                returned[key]=(issuance,'partial-prefix',(*prefix,entry),() if previous is None else previous[3])
                return None
            if action=='terminal-member':
                issuance,entry=row;previous=returned.get(key)
                if (issued.get(key) is not issuance or (previous is not None
                        and (len(previous)!=4 or previous[1]!='partial-prefix'))):
                    raise ValueError('original_study_terminal_not_issued')
                terminals=() if previous is None else previous[3]
                if len(terminals)>=16 or any(item[0]==entry[0] for item in terminals):
                    raise ValueError('original_study_terminal_duplicate_member')
                returned[key]=(issuance,'partial-prefix',() if previous is None else previous[2],(*terminals,entry))
                return None
            if action == 'partial-terminal':
                previous=returned.get(key)
                if (issued.get(key) is not row[0] or type(previous) is not tuple or len(previous)!=4
                        or previous[1]!='partial-prefix' or row[4][1] is not previous[2] or row[4][7] is not previous[3]):
                    raise ValueError('original_study_partial_terminal_not_original')
                returned[key]=row
                return None
            if action == 'get-issued':
                return issued.get(key)
            if action == 'return':
                if key not in issued or (key in returned and (len(returned[key])!=4 or returned[key][1]!='partial-prefix')):
                    raise ValueError('original_study_failure_return_not_issued')
                returned[key] = row
                return row
            if action == 'get-ACK':
                return issued.get(key), returned.get(key)
            if action == 'ACK':
                original=returned.get(key)
                if type(original) is not tuple or len(original)!=9 or original[7] is not None:
                    raise ValueError('original_study_failure_ACK_not_original_transition')
                returned[key]=(*original[:7],row,original[8])
                return returned[key]
            if action == 'get-returned':
                return issued.get(key), returned.get(key)
            row=retained.get(key)
            return row if type(row) is tuple and receipts.get(id(row)) is row else None
    return access, (lock, issued, returned, retained, receipts)


def _current_seal():
    seal = _SEAL
    if (type(seal) is not tuple or len(seal) != 13
            or type(seal[0]) is not dict or type(seal[1]) is not tuple
            or type(seal[2]) is not tuple or type(seal[3]) is not tuple):
        raise ValueError('original_study_failure_seal_changed')
    from . import ordinary_primary_publication as original_g
    if (g is not original_g or type(g) is not ModuleType
            or g._STUDY_FAILURE_CUSTODY is not seal
            or seal[0] is not g._CALLER_PANEL_READER_BINDING[0]):
        raise ValueError('original_study_failure_independent_custody_changed')
    for binding in seal[1]:
        if not g._original_scalar_function_binding_current(binding, None):
            raise ValueError('original_study_failure_endpoint_changed')
    access, code, namespace, defaults, keywords, cells, values = seal[2]
    if (access is not _ACCESS or type(access) is not FunctionType
            or access.__code__ is not code or access.__globals__ is not namespace
            or access.__defaults__ is not defaults or access.__kwdefaults__ is not keywords
            or access.__closure__ is not cells
            or any(cell.cell_contents is not value for cell, value in zip(cells, values))):
        raise ValueError('original_study_failure_private_issuance_changed')
    return seal


def _producer(name):
    seal = _current_seal()
    matches = [binding for binding in seal[3] if binding[1] == name]
    if len(matches) != 1 or not g._original_scalar_function_binding_current(matches[0], None):
        raise ValueError('original_study_failure_original_producer_changed')
    return matches[0]


def capture_original_study_issuance(value):
    seal = _current_seal()
    binding = _producer('prepare_original_caller_panel')
    frame = sys._getframe(1)
    if (frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or frame.f_locals.get('value') is not value):
        raise ValueError('original_study_failure_not_original_prepare')
    namespace = seal[0]
    data = namespace['_read'](value)
    from .ordinary_generation_transition import _record_field
    generation = data['generation']
    if _record_field(generation, 'kind') != 'study-panel-continuation':
        return None
    if data['stage'] != 'prepared' or not namespace['_reservation_pure'](data):
        raise ValueError('original_study_failure_preparation_not_current')
    predecessor = _record_field(generation, 'predecessor')
    prior = data['prior']
    material = _record_field(predecessor, 'material')
    history = data['prior_history']
    commit = frame.f_locals['prior_commit']
    reader = seal[4]
    if (type(history) is not tuple or len(history) != 3
            or history[0] != data['occurrence'] or not 2 <= len(history[2]) <= 16
            or not g._same_material(prior, material)
            or g.require_original_completion_or_publication(prior) is not commit
            or not g._original_scalar_function_binding_current(reader, None)):
        raise ValueError('original_study_failure_original_prior_unavailable')
    historical = reader[2](commit)
    row = (value, ref(data['result']), ref(data['config']), ref(prior), ref(data['runtime']),
        generation, material, history, commit, historical, data['occurrence'],
        data['reservation'], data['context'], data['work_item'],
        (namespace['_RESULT_TYPE'],namespace['_RESULT_STORAGE'],namespace['_RESULT_LAYOUT'],
            g._LAYOUTS[type(prior)],namespace['_LAYOUT_ABSENT']))
    _ACCESS('enroll', id(value), row)
    return None


def capture_original_study_return(value, outcome, billing):
    seal = _current_seal()
    binding = _producer('invoke_original_caller_panel')
    frame = sys._getframe(1)
    if (frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or frame.f_locals.get('value') is not value
            or frame.f_locals.get('outcome') is not outcome
            or frame.f_locals.get('billing') is not billing):
        raise ValueError('original_study_failure_not_original_native_return')
    issued = _ACCESS('get-issued', id(value))
    if issued is None:
        return None  # Disjoint caller-only family.
    data = seal[0]['_read'](value)
    ticket = g._ticket(outcome)
    if (issued[0] is not value or issued[5] is not data['generation']
            or data['stage'] != 'returned' or data['outcome'] is not outcome
            or data['billing'] is not billing or billing[0] is not True
            or ticket is None or not g._native_physical(ticket)
            or not g._same_material(outcome, data['material'])):
        raise ValueError('original_study_failure_actual_return_unavailable')
    # Capture actual original physical unit/lease/event layouts while the
    # genuine invocation is open. Later receipt issuance requires real exit.
    namespace=seal[0]
    unit_layout=namespace['_CAS_UNIT_LAYOUT']
    lease_layout=namespace['_CAS_LEASE_LAYOUT']
    event_layout=namespace['_CAS_EVENT_LAYOUT']
    unit_fields=_read_g_fields(data['unit'],unit_layout)
    lease_fields=_read_g_fields(unit_fields['lease'],lease_layout)
    unit_proof=(unit_layout,lease_layout,event_layout,unit_fields['lease'],
        unit_fields['retired'],lease_fields['closed'])
    # Closed actual native aggregate, before main processing/cleanup callbacks.
    row = (issued, outcome, data['material'], billing, ticket, data['unit'],
        tuple((name, data[name]) for name in ('runtime', 'config', 'result', 'prior',
            'gap', 'context', 'reservation', 'occurrence', 'runtime_maps', 'registry',
            'locks', 'generation', 'unit', 'prior_history', 'work_item', 'dispatch', 'epoch', 'terminal')),None,unit_proof)
    _ACCESS('return', id(value), row)
    return None


def capture_original_study_ACK(value, acknowledgement):
    seal=_current_seal()
    binding=_producer('publish_original_caller_panel')
    frame=sys._getframe(1)
    if (frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or frame.f_locals.get('value') is not value
            or frame.f_locals.get('historical_ack') is not acknowledgement):
        raise ValueError('original_study_failure_ACK_not_actual_publisher')
    issued,returned=_ACCESS('get-ACK',id(value))
    if issued is None:return None
    data=seal[0]['_read'](value)
    if (returned is None or data['historical_ack'] is not acknowledgement
            or type(acknowledgement) is not tuple or len(acknowledgement)!=10
            or acknowledgement[1] is not returned[4]):
        raise ValueError('original_study_failure_ACK_not_actual_return')
    _ACCESS('ACK',id(value),acknowledgement)
    return None


def capture_original_study_partial_member(value,session,outcome,receipt,payload):
    seal=_current_seal();binding=_producer('record_original_panel_member_return')
    frame=sys._getframe(1)
    if (frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or any(frame.f_locals.get(name) is not item for name,item in
                (('session',session),('outcome',outcome),('receipt',receipt),('payload',payload)))):
        raise ValueError('original_study_partial_not_original_member_return')
    issued,previous=_ACCESS('member-issued',id(value))
    if issued is None:return None
    data=seal[0]['_read'](value)
    if (issued[0] is not value or issued[5] is not data['generation']
            or data['stage']!='dispatching' or data['epoch'] is not g._epoch()
            or data['runtime'] is not receipt.runtime or data['config'] is not receipt.config
            or data['reservation'].packet.pass_id!=receipt.owner.pass_id
            or payload['occurrence']!=list(issued[10]) or payload['generation']!=frame.f_locals['generation']
            or payload['record_id']!=receipt.owner.attempt_id
            or not seal[0]['_reservation_pure'](data)):
        raise ValueError('original_study_partial_member_correspondence')
    from core.json import dumps_canonical
    reader=seal[7][1]
    if not g._original_scalar_function_binding_current(reader,None):
        raise ValueError('original_study_partial_durable_reader_changed')
    expected=g._g_builtin_pin(payload)
    if not any(type(event) is dict and event.get('action')=='original_panel_member_returned'
            and g._g_builtin_pin(event.get('panel_history'))==expected
            for event in reader[2](data['config'].out_dir)):
        raise ValueError('original_study_partial_member_not_durable')
    if not g._same_material(outcome,frame.f_locals['material']):
        raise ValueError('original_study_partial_member_material_changed')
    layouts=_ACCESS('member-layouts',id(value))
    receipt_values=_read_g_fields(receipt,layouts[0]);owner_values=_read_g_fields(receipt_values['owner'],layouts[1])
    if receipt_values['owner'] is not frame.f_locals['member']['owner']:
        raise ValueError('original_study_partial_owner_changed')
    frontier=_observed_frontier(data['config'].out_dir,issued[10])
    if not frontier:raise ValueError('original_study_partial_prior_frontier_unavailable')
    entry=(payload['record_id'],receipt,outcome,dumps_canonical(payload),frame.f_locals['material'],g._g_builtin_pin(frontier),
        ((receipt,layouts[0],tuple(receipt_values.items())),(receipt_values['owner'],layouts[1],tuple(owner_values.items()))))
    _ACCESS('member',id(value),(issued,entry))
    return None


def capture_original_study_partial_terminal(value,runtime,config,ctx,owner,receipt,error):
    """Original Runtime terminal owns actual prepared input, not completion."""
    seal=_current_seal();binding=_producer('record_original_context_panel_terminal');frame=sys._getframe(1)
    if (frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or any(frame.f_locals.get(name) is not item for name,item in
                (('value',value),('runtime',runtime),('config',config),('ctx',ctx),
                 ('owner',owner),('receipt',receipt),('error',error)))):
        raise ValueError('original_study_terminal_not_actual_runtime_hook')
    issued,previous=_ACCESS('terminal-issued',id(value))
    if issued is None:return None
    data=seal[0]['_read'](value)
    layouts=_ACCESS('input-layouts',id(value))
    receipt_values=_read_g_fields(receipt,layouts[0]);owner_values=_read_g_fields(owner,layouts[1])
    if (data['stage']!='dispatching' or data['runtime'] is not runtime or data['config'] is not config
            or data['epoch'] is not g._epoch() or receipt_values['runtime'] is not runtime or receipt_values['config'] is not config
            or receipt_values['context'] is not ctx or receipt_values['owner'] is not owner
            or owner_values['pass_id']!=data['reservation'].packet.pass_id
            or not seal[0]['_reservation_pure'](data)):
        raise ValueError('original_study_terminal_input_correspondence')
    frontier=_observed_frontier(config.out_dir,issued[10])
    if not frontier:raise ValueError('original_study_terminal_prior_frontier_unavailable')
    _ACCESS('terminal-member',id(value),(issued,
        (owner_values['attempt_id'],receipt,error,g._g_builtin_pin(frontier),
            ((receipt,layouts[0],tuple(receipt_values.items())),(owner,layouts[1],tuple(owner_values.items()))))))
    return None


def capture_original_study_partial_failure(value,error):
    seal=_current_seal();binding=_producer('invoke_original_caller_panel');frame=sys._getframe(1)
    if (frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or frame.f_locals.get('value') is not value or frame.f_locals.get('primary') is not error):
        raise ValueError('original_study_partial_not_original_dispatch_exception')
    issued,previous=_ACCESS('partial-issued',id(value))
    if issued is None or type(previous) is not tuple or len(previous)!=4 or previous[1]!='partial-prefix':return None
    data=seal[0]['_read'](value)
    if (data['stage']!='dispatching' or data['outcome'] is not None or data['billing'] is not None
            or data['historical_ack'] is not None or not seal[0]['_reservation_pure'](data)):
        raise ValueError('original_study_partial_dispatch_changed')
    unit=frame.f_locals['issued'];namespace=seal[0]
    unit_layout=namespace['_CAS_UNIT_LAYOUT'];lease_layout=namespace['_CAS_LEASE_LAYOUT'];event_layout=namespace['_CAS_EVENT_LAYOUT']
    fields=_read_g_fields(unit,unit_layout);lease=fields['lease'];closed=_read_g_fields(lease,lease_layout)['closed']
    if data['unit'] is not unit or fields['runtime'] is not issued[4]():
        raise ValueError('original_study_partial_real_unit_changed')
    if not previous[2] and not previous[3]:return None
    input_views=previous[2][0][6] if previous[2] else previous[3][0][4]
    if not _partial_views_current(input_views):
        raise ValueError('original_study_partial_input_owner_changed')
    owner=input_views[1][0]
    billing_reader=seal[9]
    if not g._original_scalar_function_binding_current(billing_reader,None):
        raise ValueError('original_study_partial_billing_reader_changed')
    reported,pending=billing_reader[2](owner,data['config'])
    # Store the exact signed partition, including unresolved reservations.
    partition=g._g_builtin_pin((reported,pending))
    details=('partial-native-prefix',previous[2],error,owner,partition,
        sum(row['cost_usd'] for row in reported),tuple(row['attempt_id'] for row in pending),previous[3],input_views[1])
    row=(issued,None,None,None,details,unit,
        tuple((name,data[name]) for name in ('runtime','config','result','prior','gap','context','reservation',
            'occurrence','runtime_maps','registry','locks','generation','unit','prior_history','work_item','dispatch','epoch','terminal')),
        None,(unit_layout,lease_layout,event_layout,lease,fields['retired'],closed))
    _ACCESS('partial-terminal',id(value),row)
    return None


def original_study_partial_known_billing(value,result,config,error):
    """Actual settled fee partition independent of publication/report eligibility."""
    seal=_current_seal();binding=seal[6];frame=sys._getframe(1)
    if (frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or frame.f_locals.get('caller_panel_handoff') is not value
            or frame.f_locals.get('study_primary_error') is not error
            or frame.f_locals.get('result') is not result or frame.f_locals.get('config') is not config):
        raise ValueError('original_study_partial_billing_not_actual_main')
    issued,returned=_ACCESS('partial-billing',id(value))
    if issued is None or type(returned) is not tuple or len(returned)!=9:return None
    details=returned[4]
    if (issued[1]() is not result or issued[2]() is not config or returned[0] is not issued
            or type(details) is not tuple or len(details)!=9 or details[0]!='partial-native-prefix'
            or details[2] is not error):return None
    if not _partial_views_current((details[8],)):
        raise ValueError('original_study_partial_billing_owner_changed')
    billing_reader=seal[9]
    if not g._original_scalar_function_binding_current(billing_reader,None):
        raise ValueError('original_study_partial_billing_reader_changed')
    reported,pending=billing_reader[2](details[3],config)
    if g._g_builtin_pin((reported,pending))!=details[4]:
        raise ValueError('original_study_partial_known_partition_changed')
    return details[5],tuple(row['attempt_id'] for row in reported)


def _partial_views_current(views):
    for obj,layout,expected in views:
        current=_read_g_fields(obj,layout)
        if any(current[name] is not original for name,original in expected):return False
    return True


def _partial_result_current(issued,result,snapshot):
    """Historical DATA compares its exact own slot; unrelated G may progress."""
    result_type,result_storage,result_layout,outcome_layout,absent=issued[14]
    fields=_read_g_fields(result,result_layout)
    if (type(result) is not result_type or fields['_lock'] is not snapshot[0]
            or fields['outcomes'] is not snapshot[1] or type(fields['outcomes']) is not list
            or len(fields['outcomes'])>65536):return False
    prior=issued[3]();matches=0
    for outcome in tuple(fields['outcomes']):
        current=_read_g_fields(outcome,outcome_layout)
        occurrence=current['file'],current['function'],current['line']
        if (type(occurrence[0]) is not str or type(occurrence[1]) is not str
                or type(occurrence[2]) is not int):return False
        if occurrence==issued[10]:
            if outcome is not prior:return False
            matches+=1
    return matches==1


def _partial_failure_view(issued,returned,result,config,prior):
    seal=_current_seal();details=returned[4]
    if (issued[1]() is not result or issued[2]() is not config or issued[3]() is not prior
            or returned[0] is not issued or returned[1] is not None or returned[2] is not None
            or returned[3] is not None or returned[7] is not None
            or type(details) is not tuple or len(details)!=9 or (not details[1] and not details[7]) or details[2] is None):return None
    data=_read_g_fields(issued[0],seal[5])
    if (data['stage']!='retired' or data['historical_ack'] is not None
            or data['outcome'] is not None or data['material'] is not None or data['billing'] is not None
            or any(data[name] is not original for name,original in returned[6])
            or not g._same_material(prior,issued[6])):return None
    unit_layout,lease_layout,event_layout,lease,retired,closed=returned[8]
    unit=_read_g_fields(returned[5],unit_layout)
    if (unit['runtime'] is not issued[4]() or unit['lease'] is not lease or unit['retired'] is not retired
            or _read_g_fields(lease,lease_layout)['closed'] is not closed
            or _read_g_fields(retired,event_layout)['_flag'] is not True
            or _read_g_fields(closed,event_layout)['_flag'] is not True):return None
    snapshot=g._reasoned_result_snapshot(result)
    if snapshot is None or [pointer for pointer,site in snapshot[2] if site==issued[10]]!=[id(prior)]:return None
    now=seal[4][2](issued[8])
    if type(now) is not tuple or len(now)!=len(issued[9]) or any(a is not b for a,b in zip(now,issued[9])):return None
    if not _partial_views_current((details[8],)):return None
    billing_reader=seal[9]
    if not g._original_scalar_function_binding_current(billing_reader,None):
        return None
    reported,pending=billing_reader[2](details[3],config)
    if g._g_builtin_pin((reported,pending))!=details[4]:return None
    from core.json import loads
    actual={row['attempt_id']:row for row in reported}
    frontier=g._g_builtin_pin(_observed_frontier(config.out_dir,issued[10]))
    if any(entry[5]!=frontier for entry in details[1]):return None
    if any(entry[3]!=frontier for entry in details[7]):return None
    for identity,receipt,terminal,original_frontier,input_views in details[7]:
        if terminal is None:return None
        for obj,layout,expected in input_views:
            current=_read_g_fields(obj,layout)
            if any(current[name] is not original for name,original in expected):return None
        values=_read_g_fields(receipt,input_views[0][1]);owner_values=_read_g_fields(values['owner'],input_views[1][1])
        if (values['runtime'] is not issued[4]() or values['config'] is not config
                or owner_values['attempt_id']!=identity or owner_values['pass_id']!=data['reservation'].packet.pass_id
                or values['unit_lease'] is not lease):return None
    for identity,receipt,outcome,encoded,material,original_frontier,input_views in details[1]:
        if not _partial_views_current(input_views):return None
        payload=loads(encoded)
        if (payload['record_id']!=identity or receipt.owner is None
                or payload['occurrence']!=list(issued[10]) or receipt.owner.pass_id!=data['reservation'].packet.pass_id
                or not g._same_material(outcome,material)):return None
        for row in payload['reported_attempts']:
            current=actual.get(row['attempt_id'])
            if current is None or any(current.get(name)!=child for name,child in row.items()):return None
    return data,snapshot


def _failure_view(issued, returned, result, config, prior):
    if type(returned) is not tuple or len(returned)!=9:return None
    if type(returned[4]) is tuple and returned[4] and returned[4][0]=='partial-native-prefix':
        return _partial_failure_view(issued,returned,result,config,prior)
    seal = _current_seal()
    if (type(issued) is not tuple or len(issued) != 15
            or type(returned) is not tuple or len(returned) != 9 or returned[0] is not issued
            or issued[1]() is not result or issued[2]() is not config or issued[3]() is not prior):
        return None
    value = issued[0]
    data = _read_g_fields(value, seal[5])
    # A real retirement is allowed; changing the actual objects/material is not.
    if (data['stage'] not in ('returned', 'processing', 'retired')
            or any(data[name] is not original for name, original in returned[6])
            or data['outcome'] is not returned[1] or data['material'] is not returned[2]
            or data['billing'] is not returned[3] or returned[3][0] is not True
            or not g._same_material(prior, issued[6])):
        return None
    unit_layout,lease_layout,event_layout,lease,retired,closed=returned[8]
    unit_fields=_read_g_fields(returned[5],unit_layout)
    lease_fields=_read_g_fields(lease,lease_layout)
    if (unit_fields['runtime'] is not issued[4]() or unit_fields['lease'] is not lease
            or unit_fields['retired'] is not retired or lease_fields['closed'] is not closed
            or _read_g_fields(retired,event_layout)['_flag'] is not True
            or _read_g_fields(closed,event_layout)['_flag'] is not True):
        return None
    snapshot = g._reasoned_result_snapshot(result)
    if snapshot is None or [pointer for pointer, site in snapshot[2] if site == issued[10]] != [id(prior)]:
        return None
    reader = seal[4]
    if not g._original_scalar_function_binding_current(reader, None):
        return None
    now = reader[2](issued[8])
    if type(now) is not tuple or len(now)!=len(issued[9]):return None
    if any(child is not original for child, original in zip(now, issued[9])):
        return None
    # Actual known invoices remain complete. Never infer settlement from a DTO.
    from .ordinary_generation_transition import _thaw_billing
    contributors = _thaw_billing(returned[3][2])
    attempts = [row['attempt_id'] for contributor in contributors for row in contributor['reported_attempts']]
    if not attempts or len(set(attempts)) != len(attempts):
        return None
    billing_reader=seal[9]
    if not g._original_scalar_function_binding_current(billing_reader,None):
        return None
    owner=g._g_read(returned[4],'receipt').owner
    reported,pending=billing_reader[2](owner,config)
    if pending:
        return None
    actual={row['attempt_id']:row for row in reported}
    for contributor in contributors:
        for row in contributor['reported_attempts']:
            current=actual.get(row['attempt_id'])
            if current is None or any(current.get(name)!=child for name,child in row.items()):
                return None
    return data, snapshot


def _observed_frontier(out_dir,occurrence):
    seal=_current_seal()
    readers=seal[11]
    for index,binding in enumerate(readers):
        if index!=1:
            if not g._original_scalar_function_binding_current(binding,None):
                raise ValueError('original_study_failure_journal_readers_changed')
            continue
        # The original owned snapshot reader has an exact None-valued keyword;
        # it is not a boolean-default policy reader and is checked separately.
        namespace,name,function,code,defaults,keywords=binding
        if (type(namespace) is not dict or len(namespace)>16384
                or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,name) is not function or type(function) is not FunctionType
                or function.__code__ is not code or function.__globals__ is not namespace
                or function.__defaults__ is not defaults or defaults is not None
                or function.__kwdefaults__ is not keywords or type(keywords) is not dict
                or len(keywords)!=1 or not frozenset(map(id,map(type,dict.keys(keywords)))).issubset((id(str),))
                or dict.get(keywords,'out_dir',False) is not None):
            raise ValueError('original_study_failure_owned_row_reader_changed')
    load,serve,descriptor,fields,digest=tuple(binding[2] for binding in readers)
    found={}
    for entry in load(out_dir):
        row=serve(entry,out_dir=out_dir)
        if row is None:continue
        raw=fields(row)
        if (raw['file'],raw['function'],raw['line_start'] or 0)!=occurrence:continue
        claim=descriptor(row)
        if claim is None:continue
        raw={name:child for name,child in raw.items() if child is not None}
        pair=(claim['commit_id'],digest(raw))
        found[pair]=True
        if len(found)>64:raise ValueError('original_study_failure_journal_frontier_bound')
    return [{'commit_id':commit,'row_sha256':sha} for commit,sha in sorted(found)]


def retain_original_study_failure(value, result, config, prior, error):
    """Exact original main exception; prior/fresh history, never current G."""
    seal = _current_seal()
    frame = sys._getframe(1)
    binding = seal[6]
    if (frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or frame.f_locals.get('caller_panel_handoff') is not value
            or frame.f_locals.get('study_primary_error') is not error
            or frame.f_locals.get('result') is not result or frame.f_locals.get('config') is not config
            or frame.f_locals.get('prior_outcome') is not prior):
        raise ValueError('original_study_failure_not_actual_main_exception')
    issued, returned = _ACCESS('get-returned', id(value))
    if issued is None or returned is None:
        return False  # Partial/unknown work has no complete native return grant.
    view = _failure_view(issued, returned, result, config, prior)
    if view is None:
        return False
    data, snapshot = view
    ack = data['historical_ack']
    if ack is not returned[7]:return False
    partial=type(returned[4]) is tuple and returned[4] and returned[4][0]=='partial-native-prefix'
    if partial and returned[4][2] is not error:return False
    reason = ('original_study_partial_work_failed_before_ACK' if partial else 'original_study_known_work_failed_after_ACK' if ack is not None
        else 'original_study_known_work_failed_before_ACK')
    if ack is not None:
        if (type(ack) is not tuple or len(ack) != 10
                or ack[0] is not g._g_read(returned[4], 'outcome')
                or ack[1] is not returned[4]):
            return False
        fresh = seal[4][2](ack[2])
        if type(fresh) is not tuple or len(fresh)!=len(ack[9]):return False
        if any(child is not original for child, original in zip(fresh, ack[9])):
            return False
    observed=_observed_frontier(config.out_dir,issued[10])
    if not observed:return False
    # Cause identity is retained in live issuance, never reconstructed from text.
    payload = {'schema_version': 1, 'role': 'original-study-retained-historical-DATA',
        'flags': {'authoritative':False,'native_sdk_attested':False,
            'current_source_authority':False,'mechanical_proof':False}, 'occurrence': list(issued[10]), 'reason': reason,
        'prior_generation': issued[7][1], 'prior_record_ids': list(issued[7][2]),
        'fresh_known_spend_usd': returned[4][5] if partial else returned[3][1], 'limitation': 'Original prior and failed study work retained as historical DATA; no current source authority.', 'observed_bindings': observed}
    event = {'action': 'original_study_retained_assessment', 'study_retention': payload}
    expected = g._g_builtin_pin(event)
    writer, reader = seal[7]
    if not all(g._original_scalar_function_binding_current(item, None) for item in (writer, reader)):
        raise ValueError('original_study_failure_original_event_io_changed')
    writer[2](config.out_dir, event)
    rows = reader[2](config.out_dir)
    if not any(type(row) is dict and all(type(key) is str for key in row)
            and g._g_builtin_pin({key: child for key, child in row.items() if key != 'integrity'}) == expected
            for row in rows):
        raise ValueError('original_study_failure_retention_not_durable')
    # Original independent post-durable issuance; ready flags or public report
    # rows cannot manufacture a receipt or authorize a changed selected prior.
    current = _failure_view(issued, returned, result, config, prior)
    if (current is None or not (_partial_result_current(issued,result,snapshot) if partial else g._reasoned_result_current(result, snapshot))
            or _observed_frontier(config.out_dir,issued[10])!=observed):
        raise ValueError('original_study_failure_changed_during_retention')
    receipt = (issued, returned, error, snapshot, payload, expected, ack)
    _ACCESS('retain', id(prior), receipt)
    return True


def original_study_failure_snapshot(result, config, outcome):
    seal = _current_seal()
    receipt = _ACCESS('snapshot', id(outcome))
    if type(receipt) is not tuple or len(receipt) != 7:
        return None
    issued, returned, error, snapshot, payload, expected, ack = receipt
    if (type(payload) is not dict or payload.get('role')!='original-study-retained-historical-DATA'
            or payload.get('reason') not in ('original_study_known_work_failed_before_ACK',
                'original_study_known_work_failed_after_ACK','original_study_partial_work_failed_before_ACK')
            or type(payload.get('flags')) is not dict
            or set(payload['flags'])!={'authoritative','native_sdk_attested','current_source_authority','mechanical_proof'}
            or any(flag is not False for flag in payload['flags'].values())
            or payload.get('limitation')!='Original prior and failed study work retained as historical DATA; no current source authority.'):
        return None
    if config is None:
        config = issued[2]()
    if config is None or _failure_view(issued, returned, result, config, outcome) is None:
        return None
    partial=type(returned[4]) is tuple and returned[4] and returned[4][0]=='partial-native-prefix'
    if not (_partial_result_current(issued,result,snapshot) if partial else g._reasoned_result_current(result, snapshot)) or error is None:
        return None
    current = _read_g_fields(issued[0], seal[5])
    if current['historical_ack'] is not ack:
        return None
    if _observed_frontier(config.out_dir,issued[10])!=payload['observed_bindings']:return None
    if g._g_builtin_pin({'action': 'original_study_retained_assessment', 'study_retention': payload}) != expected:
        return None
    closed=g._g_clone_data(payload)
    if not _ACCESS('verify',id(outcome),receipt):return None
    return closed


def seal_original_study_failure_data(runtime_type):
    global _SEAL
    frame = sys._getframe(1)
    module = sys.modules.get('core.audit.original_caller_panel_continuation')
    if (type(module) is not ModuleType or frame.f_globals is not vars(module)
            or frame.f_code is not vars(module)['seal_original_caller_panel'].__code__ or _SEAL is not None):
        raise ValueError('original_study_failure_not_definition_epoch')
    namespace = vars(module)
    from .primary_review_input import PrimaryReviewInput
    from .assessment_publication import AssessmentOwner
    _ACCESS('seal-input-layouts',0,(
        g._capture_g_layout(PrimaryReviewInput,('runtime','config','context','material','origin','owner','source','client','unit_lease')),
        g._capture_g_layout(AssessmentOwner,('registry','occurrence','generation','pass_id','attempt_id','config','target_root','out_dir','primary_input_required'))))
    def binding(function):
        return (function.__globals__, function.__name__, function, function.__code__,
            function.__defaults__, function.__kwdefaults__)
    endpoints = tuple(binding(function) for function in (
        capture_original_study_issuance, capture_original_study_return, capture_original_study_ACK,
        retain_original_study_failure, original_study_failure_snapshot, original_study_failure_report_current, _observed_frontier, _failure_view, _partial_failure_view, _partial_result_current, _partial_views_current, capture_original_study_partial_member, capture_original_study_partial_failure, capture_original_study_partial_terminal, original_study_partial_known_billing, _producer, _current_seal))
    producers = tuple(binding(namespace[name]) for name in (
        'prepare_original_caller_panel', 'invoke_original_caller_panel', 'publish_original_caller_panel', '_read', '_reservation_pure','record_original_context_panel_terminal'))
    main = namespace['_FUNCTIONS'][0]
    retained = g._CALLER_PANEL_RETAINED_CUSTODY
    orchestrator=main.__globals__
    from .ordinary_generation_transition import _signed_pass_records
    from . import original_panel_handoff as panel
    producers=(*producers,binding(panel.record_original_panel_member_return))
    from core.coverage.journal import require_complete_entries
    from core.coverage.ordinary_commit import committed_snapshot,descriptor,_entry_fields,signed_row_sha256
    journal_readers=tuple(binding(function) for function in (
        require_complete_entries,committed_snapshot,descriptor,_entry_fields,signed_row_sha256))
    report_bindings=tuple(binding(vars(panel)[name]) for name in (
        'capture_original_panel_report','write_original_panel_report','_study_failure_export_frame_current'))
    cleanup=(*_CUSTODY,runtime_type,runtime_type.close.__code__,runtime_type.close.__globals__)
    _SEAL = (namespace, endpoints, (_ACCESS, _ACCESS.__code__, _ACCESS.__globals__,
        _ACCESS.__defaults__, _ACCESS.__kwdefaults__, _ACCESS.__closure__,
        tuple(cell.cell_contents for cell in _ACCESS.__closure__)), producers,
        retained[4][0], namespace['_LAYOUT'], binding(main), (retained[3], retained[5]),
        binding(orchestrator['_finalize_original_study_failure_report']),binding(_signed_pass_records),report_bindings,journal_readers,cleanup)
    g.register_original_study_failure_custody(_SEAL,cleanup)
    from .knowledge_runtime import _bind_original_study_failure_cleanup
    _bind_original_study_failure_cleanup(cleanup)
    return tuple(binding(function) for function in (
        capture_original_study_issuance, capture_original_study_return, capture_original_study_ACK,
        retain_original_study_failure, original_study_failure_snapshot, original_study_failure_report_current,
        capture_original_study_partial_member,capture_original_study_partial_failure,original_study_partial_known_billing,capture_original_study_partial_terminal))


_ACCESS, _CUSTODY = _definition()
del _definition


def original_study_failure_report_current(frame, result, config):
    """Only the actual original main exception finalizer may export DATA."""
    seal = _current_seal()
    caller = sys._getframe(1)
    check = seal[10][2]
    if (caller.f_code is not check[3] or caller.f_globals is not check[0]
            or caller.f_locals.get('frame') is not frame
            or frame is not caller.f_back):
        return False
    if not any(frame.f_code is binding[3] and frame.f_globals is binding[0]
            for binding in seal[10][:2]):
        return False
    finalizer = frame.f_back
    binding = seal[8]
    main = finalizer.f_back if finalizer is not None else None
    if (finalizer is None or finalizer.f_code is not binding[3] or finalizer.f_globals is not binding[0]
            or finalizer.f_locals.get('result') is not result or finalizer.f_locals.get('config') is not config
            or main is None or main.f_code is not seal[6][3] or main.f_globals is not seal[6][0]
            or main.f_locals.get('study_primary_error') is not finalizer.f_locals.get('error')
            or main.f_locals.get('caller_panel_handoff') is not finalizer.f_locals.get('value')):
        return False
    value = finalizer.f_locals['value']
    prior = main.f_locals['prior_outcome']
    if original_study_failure_snapshot(result, config, prior) is not None:
        return True
    # Cancellation after successful CAS keeps that actual new selection; no old
    # owner is restored and a stale new ticket cannot qualify this alternative.
    data = _read_g_fields(value, seal[5])
    if data['stage'] != 'acknowledged' or data['result'] is not result or data['config'] is not config:
        return False
    selected = data['outcome']
    snapshot = g._reasoned_result_snapshot(result)
    if snapshot is None or [pointer for pointer, site in snapshot[2] if site == data['occurrence']] != [id(selected)]:
        return False
    return g.require_original_completion_or_publication(selected) is not None
