"""Binary round declarations preserve consumed DATA; they issue no live owner."""
from copy import deepcopy

import pytest

from core.audit.knowledge_resume_journal import ResumeState, _key, _prefix, _validate_stored_record


def _state():
    state=ResumeState()
    state.commit(state.stage("segment_started", {"segment":1,"namespace":"a"*32,
        "configuration":"b"*64,"accounting_sequence":0}))
    return state


def _body():
    return {"schema_version":1,"role":"original_binary_callee_round_v1",
        "unit":["binary:module","caller",0],"namespace":"a"*32,"configuration":"b"*64,
        "packet_id":"c"*32,"round":1,"calls":2,"required_calls":1,
        "binary_input":{"module_sha256":"d"*64,"module_version":[1,2,4096,4,5],
            "address":4096,"size":32,"representation":"decompilation","view_sha256":"e"*64,
            "analysis_sha256":"f"*64,"threat_model_sha256":None,"integer_abi_sha256":"0"*64},
        "contexts":[{"kind":"binary_callee_assessments","id":"context:binary_callee_assessments:"+"1"*64,
            "version":"1"*64,"rendered_sha256":"1"*64}],"accounting_sequence":2}


def test_binary_round_exact_replay_consumes_once_and_never_rewinds():
    state=_state();body=_body()
    state.commit(state.stage("binary_round_reserved",body))
    assert state.floor(body["unit"])=={"unit":body["unit"],"calls":2,"rounds":1,"unknown":False}
    # A replay remains DATA even after a later independently consumed floor.
    state.commit(state.stage("consumption_reserved",{"units":[{"unit":body["unit"],
        "calls":4,"rounds":2,"unknown":False}],"jobs":[],"work_id":None,"accounting_sequence":4}))
    assert state.stage("binary_round_reserved",deepcopy(body))==[]
    assert state.floor(body["unit"])["rounds"]==2 and state.accounting_sequence==4
    # Both historical indexes validate as closed DATA. No packet/runtime key.
    for key,value in state.items.items():_validate_stored_record(key,value)
    assert set(state.items)=={_key("u",body["unit"]),"b:"+body["packet_id"],_key("q",[body["unit"],1])}


@pytest.mark.parametrize("change",["packet-reuse-other-unit","same-round-new-packet","same-packet-new-round",
    "changed-context","changed-binary","changed-namespace","changed-config"])
def test_binary_round_conflicting_relation_rejected_without_mutation(change):
    state=_state();body=_body();state.commit(state.stage("binary_round_reserved",body));before=deepcopy(state.items)
    bad=deepcopy(body)
    if change=="packet-reuse-other-unit":bad["unit"][1]="other"
    elif change=="same-round-new-packet":bad["packet_id"]="2"*32
    elif change=="same-packet-new-round":bad["round"]=2
    elif change=="changed-context":bad["contexts"][0].update(version="2"*64,rendered_sha256="2"*64,id="context:binary_callee_assessments:"+"2"*64)
    elif change=="changed-binary":bad["binary_input"]["address"]+=1
    elif change=="changed-namespace":bad["namespace"]="2"*32
    else:bad["configuration"]="2"*64
    with pytest.raises(ValueError):state.stage("binary_round_reserved",bad)
    assert state.items==before


@pytest.mark.parametrize("change",["bool-round","bool-calls","zero-round","source-line","source-unit",
    "mixed-context","unknown-kind","wrong-render","tuple-module-version","foreign-field"])
def test_binary_round_closed_data_schema(change):
    state=_state();body=_body()
    if change=="bool-round":body["round"]=True
    elif change=="bool-calls":body["calls"]=True
    elif change=="zero-round":body["round"]=0
    elif change=="source-line":body["unit"][2]=1
    elif change=="source-unit":body["unit"][0]="caller.c"
    elif change=="mixed-context":body["contexts"].append(deepcopy(body["contexts"][0]))
    elif change=="unknown-kind":body["contexts"][0]["kind"]="study"
    elif change=="wrong-render":body["contexts"][0]["rendered_sha256"]="2"*64
    elif change=="tuple-module-version":body["binary_input"]["module_version"]=(1,2,3,4,5)
    else:body["jobs"]=[]
    with pytest.raises(ValueError):state.stage("binary_round_reserved",body)
    assert not state.items


@pytest.mark.parametrize("unknown",[False,True])
def test_binary_round_decreased_or_unknown_floor_never_reopens(unknown):
    state=_state();body=_body()
    state.commit(state.stage("consumption_reserved",{"units":[{"unit":body["unit"],
        "calls":3,"rounds":1,"unknown":unknown}],"jobs":[],"work_id":None,"accounting_sequence":3}))
    body.update(packet_id="2"*32,round=2,accounting_sequence=3)
    with pytest.raises(ValueError):state.stage("binary_round_reserved",body)
    assert state.floor(body["unit"])["unknown"] is unknown


@pytest.mark.parametrize("index",["packet","round","unit"])
def test_binary_round_missing_index_partition_fails_closed(index):
    state=_state();body=_body()
    key={"packet":"b:"+body["packet_id"],"round":_key("q",[body["unit"],1]),"unit":_key("u",body["unit"])}[index]
    state.coverage_unknown.add(_prefix(key))
    with pytest.raises(ValueError):state.stage("binary_round_reserved",body)
    assert not state.items
