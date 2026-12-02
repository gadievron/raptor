"""Semantic regression cases; no model/provider/backend execution."""
from types import SimpleNamespace

import pytest

from core.audit import orchestrator as orch
from core.audit.layer_resolution import LayerClaim, LayerVerdict, mechanical_claim_from_record
from core.evidence import EvidenceRecord


@pytest.mark.parametrize('status', ['clean','suspicious'])
@pytest.mark.parametrize('sink_unreachable', [False,True])
def test_flow_prose_and_scope_flag_do_not_assert_mechanical_truth(status,sink_unreachable):
    outcome=SimpleNamespace(status=status,review_result={'body':'actual model claim'},evidence_tool='')
    ctx={'mechanical_evidence':'param n flows to return; source inventory only',
         'sink_unreachable':sink_unreachable,'_graded_mechanical':['a grade is not a flow assertion']}
    assert orch._check_layer_disagreement(outcome,ctx,{'file':'a.py','name':'f'}) is None


def test_actual_parser_dangerous_flow_survives_prompt_fusion():
    from core.analysis.taint_approx import extract_taint_approx_c
    approx=extract_taint_approx_c('int caller(char *n) { return system(n); }')['caller']
    assert approx.dangerous_flows
    record=EvidenceRecord(file='a.c',function='caller',taint_approx=approx)
    claim=mechanical_claim_from_record(record)
    assert claim.reachable is True and claim.has_flow is True
    from core.audit.evidence_grade import grade_evidence_record
    fields=(claim.reachable,claim.has_flow)
    ctx={'_mechanical_layer_claim':fields,'_graded_mechanical':grade_evidence_record(record)}
    orch._fuse_all_evidence(ctx)
    assert ctx['_mechanical_layer_claim'] is fields
    assert '_graded_mechanical' not in ctx
    outcome=SimpleNamespace(status='clean',review_result={'body':'model claims clean'},evidence_tool='')
    conflict=orch._check_layer_disagreement(outcome,ctx,{'file':'a.c','name':'caller','language':'c'})
    assert conflict is not None and conflict.winner is LayerVerdict.MECHANICAL


def test_sink_presence_does_not_claim_input_flow():
    claim=mechanical_claim_from_record(EvidenceRecord(file='a.c',function='f',binary_sink_edges=[{'callee':'system'}]))
    assert claim.reachable is True and claim.has_flow is None


def test_scope_only_unreachable_and_return_summary_are_unknown():
    record=EvidenceRecord(file='a.py',function='f',sink_unreachable=True,taint_summary=SimpleNamespace(param_taints_return=True))
    assert mechanical_claim_from_record(record) is None


def test_explicit_structured_negative_and_dynamic_positive_remain_comparable():
    outcome=SimpleNamespace(status='suspicious',review_result={'body':'model claim'},evidence_tool='dynamic:sanitizer')
    claim=LayerClaim(layer=LayerVerdict.MECHANICAL,reachable=False,has_flow=None)
    conflict=orch._check_layer_disagreement(outcome,{'_mechanical_layer_claim':(claim.reachable,claim.has_flow)},
        {'file':'a.c','name':'f','language':'c'})
    assert conflict is not None and conflict.dynamic_claim.reachable is True
    assert conflict.mechanical_claim.has_flow is None


@pytest.mark.parametrize('field', ['joern_flows','imported_joern_flows'])
def test_only_structured_parameter_to_sink_flow_is_a_flow_claim(field):
    from packages.joern.models import TaintFlow
    record=EvidenceRecord(file='a.c',function='f')
    setattr(record,field,[{'flow':'unqualified prose'}])
    assert mechanical_claim_from_record(record) is None
    setattr(record,field,[TaintFlow(source_method='f',source_param='n',sink_call='system',sink_arg_idx=0)])
    claim=mechanical_claim_from_record(record)
    assert claim.reachable is True and claim.has_flow is True
