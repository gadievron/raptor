"""Binary consumed-floor DATA identity, no native controller/owner restoration."""
from copy import deepcopy
import json
import pytest
from core.audit import knowledge_resume_journal as resume
from core.audit import knowledge_checkpoint as bounded
from core.audit.tests.test_binary_round_reservation_data import _state, _body


@pytest.mark.parametrize('unit',[
    ['unit.c','entry',3],['dir/unit.c','entry',0],['binary:module','entry',0],
    ('binary:module-1.elf','entry',0),
])
def test_exact_source_and_binary_consumed_unit_namespaces_stay_separate(unit):
    assert resume._unit(unit)==tuple(unit)
    assert bounded._path(unit[0]) is (not unit[0].startswith('binary:'))
    state=_state()
    assert state.floor(unit)=={'unit':list(unit),'calls':0,'rounds':0,'unknown':False}


@pytest.mark.parametrize('unit',[
    ['binary:','entry',0],['binary:/module','entry',0],['binary:../module','entry',0],
    ['binary:module/child','entry',0],['binary:module\\child','entry',0],
    ['binary:module:other','entry',0],['binary:module','entry',1],
    ['binary:module','entry',True],['binary:module','entry',-1],
    ['binary:'+('x'*513),'entry',0],['binary:module','',0],
    ['/unit.c','entry',1],['../unit.c','entry',1],['unit.c','entry',True],
])
def test_malformed_or_mixed_resume_identity_never_creates_floor(unit):
    state=_state();before=deepcopy(state.items)
    with pytest.raises(ValueError,match='resume_unit_identity_invalid'):state.floor(unit)
    with pytest.raises(ValueError):
        state.stage('consumption_reserved',{'units':[{'unit':unit,'calls':2,'rounds':1,'unknown':False}],
            'jobs':[],'work_id':None,'accounting_sequence':2})
    assert state.items==before
    body=_body();body['unit']=list(unit)
    with pytest.raises(ValueError):state.stage('binary_round_reserved',body)
    assert state.items==before


def test_mixed_source_binary_snapshot_roundtrip_preserves_unknown_and_consumed_floors(tmp_path):
    state=_state();body=_body();source=['unit.c','caller',3]
    state.commit(state.stage('consumption_reserved',{'units':[
        {'unit':source,'calls':7,'rounds':2,'unknown':False}],
        'jobs':[],'work_id':None,'accounting_sequence':2}))
    state.commit(state.stage('binary_round_reserved',body))
    state.commit(state.stage('consumption_reserved',{'units':[
        {'unit':body['unit'],'calls':4,'rounds':2,'unknown':True}],
        'jobs':[],'work_id':None,'accounting_sequence':4}))
    identity={'run_id':'owned-data-run','pass_id':'a'*32,'attempt_id':'b'*32,'segment':1}
    snapshots=resume.PartitionSnapshots(tmp_path,identity)
    root,_reference=snapshots.prepare(state,(5,'e'*64))
    restored=resume.PartitionSnapshots.load_pages(tmp_path,root,identity)
    assert restored.coverage_unknown==set() and restored.items==state.items
    assert restored.floor(source)=={'unit':source,'calls':7,'rounds':2,'unknown':False}
    assert restored.floor(body['unit'])=={'unit':body['unit'],'calls':4,'rounds':2,'unknown':True}
    before=deepcopy(restored.items)
    assert restored.stage('binary_round_reserved',deepcopy(body))==[]
    assert restored.items==before and restored.accounting_sequence==4
    later=deepcopy(body);later.update(packet_id='f'*32,round=3,calls=5,accounting_sequence=5)
    with pytest.raises(ValueError,match='resume_binary_round_floor_not_advanced'):
        restored.stage('binary_round_reserved',later)
    assert restored.items==before
    for key,value in restored.items.items():resume._validate_stored_record(key,value)
    assert resume._key('u',source)!=resume._key('u',body['unit'])
    assert json.loads(json.dumps(restored.items))==restored.items
    assert set(vars(restored))=={'items','buckets','dirty','coverage_unknown',
        'segment','namespace','configuration','accounting_sequence'}
    # Preparing/loading this DATA snapshot is not an authenticated root anchor,
    # live reservation or source identity; no runtime/controller is constructed.


def test_malformed_binary_stored_floor_quarantines_partition_not_false_zero(tmp_path):
    state=_state();body=_body();state.commit(state.stage('binary_round_reserved',body))
    key=resume._key('u',body['unit']);bad=deepcopy(state.items[key]);bad['unit'][2]=1
    state.items[key]=bad
    identity={'run_id':'owned-data-run','pass_id':'a'*32,'attempt_id':'b'*32,'segment':1}
    root,_=resume.PartitionSnapshots(tmp_path,identity).prepare(state,(3,'e'*64))
    restored=resume.PartitionSnapshots.load_pages(tmp_path,root,identity)
    assert resume._prefix(key) in restored.coverage_unknown
    with pytest.raises(ValueError,match='resume_unit_partition_coverage_unknown'):
        restored.floor(body['unit'])
