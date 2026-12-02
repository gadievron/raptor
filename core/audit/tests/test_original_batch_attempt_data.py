"""Unrun DATA mechanisms only; fixtures are NOT native owners or MAC proof.

Fold.observe deliberately starts AFTER authenticated-reader verification. These
controls cannot qualify file/MAC/actual SDK/producer/cold-resume integration.
"""
from copy import deepcopy
import pytest
from core.coverage import journal_mac
from core.audit import knowledge_resume_journal as journal
from core.audit.knowledge_resume_batch_attempts import (
    _ACTION, _BatchFold, _members, matching_batch_consumption, is_batch_work, apply_batch_attempt_data,
)

_IDENTITY = {"run_id": "fixture-run", "pass_id": "fixture-pass", "attempt_id": "fixture-attempt"}
_BINDING = "fixture-only-not-authentication"


def _row(event="accepted"):
    members = []
    # Original order deliberately differs from sorted WAL metadata-lock order.
    for i, name in enumerate(("z.py", "a.py"), 1):
        members.append({"unit": [name, "target", i], "pass_id": str(i) * 32,
                        "owner_generation": i, "producer_attempt_id": str(i+2) * 32,
                        "material_digest": "a" * 64, "source_digest": "b" * 64,
                        "source_version": [1, 10+i, 4, -1, 5]})
    row = {"action": _ACTION, "schema_version": 1, "identity": dict(_IDENTITY),
           "run_binding": _BINDING, "configuration": "c" * 64, "event": event,
           "members": members, "scope_occurrence": "d" * 32,
           "original_sdk_attempt": {"call_id": "call", "attempt_id": "sdk-attempt",
                "work_id": "glance:" + "e" * 32, "beneficiaries": ["1" * 32, "2" * 32],
                "call_class": "review", "provider": "anthropic", "model": "fixture"},
           "admission_receipt": ["f" * 32, 7, "a" * 64], "accepted_digest": None,
           "authority": False, "source_verified": False,
           journal_mac.TOKEN_KEY: "UNVERIFIED-DATA-FIXTURE"}
    return row


def _response(accepted):
    value = deepcopy(accepted)
    value["event"] = "response"
    value["accepted_digest"] = journal._digest({k:v for k,v in accepted.items() if k != journal_mac.TOKEN_KEY})
    return value


def _actual(accepted):
    row = deepcopy(accepted["original_sdk_attempt"])
    row.update(billing_state="reported", outcome_event="call", actual_cost_usd="0.12")
    return {row["attempt_id"]: row}


def _observe(fold, row):
    fold.observe(row, _IDENTITY, _BINDING)


def test_one_accounting_attempt_completes_all_original_members_without_cost_duplication():
    accepted = _row();fold = _BatchFold();actual = _actual(accepted);before = deepcopy(actual)
    _observe(fold, accepted);_observe(fold, _response(accepted))
    result = fold.finish(actual)
    assert len(fold.accepted) == len(actual) == 1
    assert len(result.covered) == 2 and result.complete == result.covered
    assert actual == before  # DATA reader neither creates nor refunds accounting.
    receipt = tuple(accepted["admission_receipt"])
    assert result.cohorts[receipt][0] == tuple(tuple(m["unit"]) for m in accepted["members"])


@pytest.mark.parametrize("fault", ["no_response", "no_accounting", "unknown_billing", "no_call",
                                   "wrong_call", "wrong_provider", "wrong_beneficiaries"])
def test_unknown_or_mismatched_result_and_money_blocks_whole_cohort(fault):
    accepted = _row();fold = _BatchFold();_observe(fold, accepted);actual = _actual(accepted)
    if fault != "no_response":_observe(fold, _response(accepted))
    row = actual["sdk-attempt"]
    if fault == "no_accounting":actual.clear()
    elif fault == "unknown_billing":row["billing_state"] = "unreported"
    elif fault == "no_call":row["outcome_event"] = None
    elif fault == "wrong_call":row["call_id"] = "another"
    elif fault == "wrong_provider":row["provider"] = "another"
    elif fault == "wrong_beneficiaries":row["beneficiaries"].reverse()
    result = fold.finish(actual)
    assert len(result.covered) == 2 and result.complete == frozenset()


@pytest.mark.parametrize("fault", ["subset", "reordered", "source", "generation", "pass", "receipt", "configuration"])
def test_response_cannot_retarget_original_cohort_or_occurrence(fault):
    accepted = _row();fold = _BatchFold();_observe(fold, accepted);response = _response(accepted)
    if fault == "subset":response["members"].pop()
    elif fault == "reordered":response["members"].reverse()
    elif fault == "source":response["members"][1]["source_digest"] = "0" * 64
    elif fault == "generation":response["members"][1]["owner_generation"] += 1
    elif fault == "pass":response["members"][1]["pass_id"] = "0" * 32
    elif fault == "receipt":response["admission_receipt"][1] += 1
    else:response["configuration"] = "0" * 64
    with pytest.raises(ValueError):_observe(fold, response)
    assert len(fold.finish(_actual(accepted)).covered) == 2
    assert not fold.finish(_actual(accepted)).complete


@pytest.mark.parametrize("fault", ["duplicate_attempt", "duplicate_receipt", "duplicate_response", "per_beneficiary_rows"])
def test_one_actual_attempt_and_receipt_cannot_split_or_repeat(fault):
    accepted = _row();fold = _BatchFold();_observe(fold, accepted);other = deepcopy(accepted)
    if fault == "duplicate_receipt":other["original_sdk_attempt"]["attempt_id"] = "another-sdk-attempt"
    elif fault == "duplicate_response":
        other = _response(accepted);_observe(fold, other)
    elif fault == "per_beneficiary_rows":
        other["members"] = other["members"][:1]
        other["original_sdk_attempt"]["beneficiaries"] = other["original_sdk_attempt"]["beneficiaries"][:1]
    with pytest.raises(ValueError):_observe(fold, other)
    assert len(fold.accepted) == 1


@pytest.mark.parametrize("legacy_first", [False, True])
def test_same_actual_attempt_cannot_be_counted_by_singular_and_batch_actions(legacy_first):
    accepted = _row();fold = _BatchFold()
    if legacy_first:
        fold.legacy_attempt("sdk-attempt")
        with pytest.raises(ValueError):_observe(fold, accepted)
    else:
        _observe(fold, accepted)
        with pytest.raises(ValueError):fold.legacy_attempt("sdk-attempt")


@pytest.mark.parametrize("fault", ["bool_generation", "subclass_generation", "duplicate_unit", "bool_stat", "short_stat"])
def test_member_data_refuses_coercion_and_incomplete_stat_binding(fault):
    class IntegerSubclass(int):pass
    members = _row()["members"]
    if fault == "bool_generation":members[1]["owner_generation"] = True
    elif fault == "subclass_generation":members[1]["owner_generation"] = IntegerSubclass(2)
    elif fault == "duplicate_unit":members[1]["unit"] = members[0]["unit"]
    elif fault == "bool_stat":members[1]["source_version"][1] = True
    else:members[1]["source_version"].pop()
    with pytest.raises(ValueError):_members(members)


def _wal(accepted):
    return {"namespace": accepted["admission_receipt"][0], "body": {
        "units": [{"unit": m["unit"], "calls": 2, "rounds": 0, "unknown": False}
                  for m in sorted(accepted["members"], key=lambda m: tuple(m["unit"]))],
        "jobs": [], "work_id": accepted["original_sdk_attempt"]["work_id"]}}


@pytest.mark.parametrize("fault", ["healthy", "subset", "extra", "wrong_work", "jobs", "not_call", "jump_call", "bool_call", "float_call", "wrong_configuration", "changed_round", "bool_round", "float_round", "missing_round", "extra_field", "unknown_true", "unknown_nonbool", "prior_unknown"])
def test_exact_complete_consumption_join_preserves_original_all_member_floor_boundary(fault):
    accepted = _row();fold = _BatchFold();_observe(fold, accepted);_observe(fold, _response(accepted))
    recovered = fold.finish(_actual(accepted));wal = _wal(accepted)
    previous = {tuple(m["unit"]):{"unit":list(m["unit"]),"calls":1,"rounds":0,"unknown":False}
                for m in accepted["members"]}
    configuration = accepted["configuration"]
    if fault == "subset":wal["body"]["units"].pop()
    elif fault == "extra":wal["body"]["units"].append({"unit":["other.py","target",1],"calls":2})
    elif fault == "wrong_work":wal["body"]["work_id"] = "another"
    elif fault == "jobs":wal["body"]["jobs"] = [{"lineage":"unrelated"}]
    elif fault == "not_call":wal["body"]["units"][1]["calls"] = 1
    elif fault == "jump_call":wal["body"]["units"][1]["calls"] = 3
    elif fault == "bool_call":wal["body"]["units"][1]["calls"] = True
    elif fault == "float_call":wal["body"]["units"][1]["calls"] = 2.0
    elif fault == "wrong_configuration":configuration = "0" * 64
    elif fault == "changed_round":wal["body"]["units"][1]["rounds"] = 1
    elif fault == "bool_round":wal["body"]["units"][1]["rounds"] = False
    elif fault == "float_round":wal["body"]["units"][1]["rounds"] = 0.0
    elif fault == "missing_round":wal["body"]["units"][1].pop("rounds")
    elif fault == "extra_field":wal["body"]["units"][1]["extra"] = 0
    elif fault == "unknown_true":wal["body"]["units"][1]["unknown"] = True
    elif fault == "unknown_nonbool":wal["body"]["units"][1]["unknown"] = 0
    elif fault == "prior_unknown":previous[tuple(wal["body"]["units"][1]["unit"])]["unknown"] = True
    args = (recovered, wal, accepted["admission_receipt"][1], accepted["admission_receipt"][2], configuration, previous)
    if fault == "healthy":assert matching_batch_consumption(*args) == tuple(accepted["admission_receipt"])
    else:
        with pytest.raises(ValueError):matching_batch_consumption(*args)
    assert all(value["calls"] == 1 for value in previous.values())  # No floor reset/mutation.


def test_batch_work_prefix_is_only_conservative_unknown_classification():
    assert is_batch_work("glance:" + "e"*32)
    assert is_batch_work("glance:malformed")  # Also refused until exact association.
    assert not is_batch_work("ordinary") and not is_batch_work(None)


def test_canonical_single_call_preserves_nonzero_existing_round_floor():
    accepted=_row();fold=_BatchFold();_observe(fold,accepted)
    recovery=fold.finish(_actual(accepted));wal=_wal(accepted)
    previous={tuple(m["unit"]):{"unit":m["unit"],"calls":1,"rounds":3,"unknown":False}
              for m in accepted["members"]}
    for effect in wal["body"]["units"]:effect["rounds"]=3
    assert matching_batch_consumption(recovery,wal,7,"a"*64,"c"*64,previous)==tuple(accepted["admission_receipt"])
    assert all(value["rounds"]==3 for value in previous.values())


@pytest.mark.parametrize("fault",["bool_calls","float_rounds","unknown_int","extra"])
def test_malformed_prior_effect_is_refused_before_counter_comparison(fault):
    accepted=_row();fold=_BatchFold();_observe(fold,accepted);wal=_wal(accepted)
    previous={tuple(m["unit"]):{"unit":m["unit"],"calls":1,"rounds":0,"unknown":False}
              for m in accepted["members"]}
    member=previous[tuple(accepted["members"][1]["unit"])]
    if fault=="bool_calls":member["calls"]=True
    elif fault=="float_rounds":member["rounds"]=0.0
    elif fault=="unknown_int":member["unknown"]=0
    else:member["extra"]=0
    with pytest.raises(ValueError):
        matching_batch_consumption(fold.finish(_actual(accepted)),wal,7,"a"*64,"c"*64,previous)


@pytest.mark.parametrize("older_fault",["no_response","unknown_billing"])
def test_later_complete_attempt_never_erases_older_same_cohort_uncertainty(older_fault):
    older=_row();later=deepcopy(older)
    later["original_sdk_attempt"]["attempt_id"]="later-sdk-attempt"
    later["admission_receipt"][1]=8;later["admission_receipt"][2]="b"*64
    fold=_BatchFold();_observe(fold,older)
    if older_fault!="no_response":_observe(fold,_response(older))
    _observe(fold,later);_observe(fold,_response(later))
    actual=_actual(older);actual.update(_actual(later))
    if older_fault=="unknown_billing":actual["sdk-attempt"]["billing_state"]="unreported"
    recovery=fold.finish(actual);blocked=set();seen=set()
    for accepted in (older,later):
        for member in accepted["members"]:
            pair=(tuple(member["unit"]),*accepted["admission_receipt"])
            work=accepted["original_sdk_attempt"]["work_id"]
            work_known=all(value["billing_state"]=="reported" and value["outcome_event"]=="call"
                           for value in actual.values() if value["work_id"]==work)
            assert apply_batch_attempt_data(recovery,pair,blocked,seen,work_known=work_known)
    assert blocked=={tuple(member["unit"]) for member in older["members"]}
    assert seen==recovery.covered and len(recovery.complete)==2
    assert actual["later-sdk-attempt"]["actual_cost_usd"]=="0.12"
    assert len(actual)==2  # Distinct accounting attempts retained, never collapsed/refunded.


def test_complete_attempt_cannot_bypass_other_unknown_billing_for_same_work():
    accepted=_row();fold=_BatchFold();_observe(fold,accepted);_observe(fold,_response(accepted))
    actual=_actual(accepted);other=deepcopy(actual["sdk-attempt"])
    other.update(attempt_id="other-original-attempt",billing_state="unreported")
    actual[other["attempt_id"]]=other
    recovery=fold.finish(actual);assert recovery.complete==recovery.covered
    # Same actual reader helper keeps the ORIGINAL work accounting gate even
    # when this one exact accepted/response association is complete.
    work=accepted["original_sdk_attempt"]["work_id"]
    work_known=all(value["billing_state"]=="reported" and value["outcome_event"]=="call"
                   for value in actual.values() if value["work_id"]==work)
    blocked=set();seen=set()
    for pair in recovery.covered:
        assert apply_batch_attempt_data(recovery,pair,blocked,seen,work_known=work_known)
    assert blocked=={tuple(member["unit"]) for member in accepted["members"]}
    assert len(actual)==2 and actual["other-original-attempt"]["billing_state"]=="unreported"


@pytest.mark.parametrize("work", ["flow:"+"1"*32, "flow:", "flow:"+"1"*31,
                                   "flow:"+"z"*32, "unknown:"+"1"*32])
def test_flow_data_work_codec_is_closed_without_creating_flow_authority(work):
    accepted=_row();accepted["original_sdk_attempt"]["work_id"]=work
    fold=_BatchFold()
    if work=="flow:"+"1"*32:
        _observe(fold,accepted);_observe(fold,_response(accepted))
        recovered=fold.finish(_actual(accepted))
        assert recovered.complete==recovered.covered and len(recovered.covered)==2
    else:
        with pytest.raises(ValueError):_observe(fold,accepted)
    # Shape folding does NOT authenticate a Scope/issuer, supply a MAC or
    # establish identity of the actual native LLMResponse returned to producer.


@pytest.mark.parametrize("flow_first", [False,True])
def test_one_sdk_attempt_cannot_be_recorded_twice_by_glance_and_flow(flow_first):
    glance=_row();flow=deepcopy(glance)
    flow["original_sdk_attempt"]["work_id"]="flow:"+"2"*32
    first,second=(flow,glance) if flow_first else (glance,flow)
    fold=_BatchFold();_observe(fold,first)
    with pytest.raises(ValueError):_observe(fold,second)
    assert len(fold.accepted)==1
    assert not fold.finish(_actual(first)).complete


def test_missing_flow_metadata_is_conservatively_classified_not_native_permission():
    assert is_batch_work("flow:"+"3"*32)
    assert is_batch_work("flow:malformed")
    assert not is_batch_work({"family":"flow"})
