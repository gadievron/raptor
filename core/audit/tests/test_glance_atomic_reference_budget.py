"""Atomic reading within the existing glance source and bounded total budget."""
from copy import deepcopy

import pytest
from core.audit.context import format_context_for_prompt
from core.audit.llm_review import _prompt_budget
from core.audit.reference_foundation import foundation_answers, review_has_current_foundation
from core.audit.reference_inputs import reference_inputs_from_delivery
from core.llm.prompt_budget import estimate_tokens


def context(variant='active'):
    source=('export function render(s) {\n document.body.innerHTML = s;\n}' if variant=='active' else
            'export function render(s) {\n const local=document.implementation.createHTMLDocument("");\n local.body.innerHTML=s;\n}')
    answers=foundation_answers('javascript',request_id='owned-initial',file='unit.js',source=source)
    return {'file':'unit.js','function':'render','line_start':1,'line_end':len(source.splitlines()),
            'source':source,'language':'javascript','triage_bucket':'glance',
            'triage_token_budget':500,'language_reference_answers':answers}


@pytest.mark.parametrize('variant',['active','created'])
def test_owned_initial_reading_is_complete_or_omitted_at_exact_budget(variant):
    original=context(variant)
    ctx=deepcopy(original)
    prompt=format_context_for_prompt(ctx,budget_limit=1024)
    assert estimate_tokens(prompt)<=1024
    answer,=ctx['language_reference_answers']
    row,=ctx['language_reference_delivery']
    assert row['delivered'] is True  # Root must establish actual DOM packet fits1024.
    assert row['missing_facts']==list(answer.missing_facts)
    assert row['correspondence_ids']==[] and row['answer_status']=='needs_target_facts'
    assert all(entry.render_core() in prompt for entry in answer.entries)
    assert all(condition in prompt for entry in answer.entries for condition in entry.conditions)
    assert all(citation in prompt for entry in answer.entries for citation in entry.citations)
    assert ctx['source']==original['source'] and ctx['triage_bucket']=='glance'
    snapshot=reference_inputs_from_delivery(ctx['language_reference_delivery'],ctx['language_reference_answers'])
    assert review_has_current_foundation({'reference_inputs':snapshot},source=ctx['source'],file='unit.js')


def test_small_explicit_budget_has_no_partial_core_or_reuse_credit():
    ctx=context()
    prompt=format_context_for_prompt(ctx,budget_limit=128)
    assert estimate_tokens(prompt)<=128
    answer,=ctx['language_reference_answers']
    row,=ctx['language_reference_delivery']
    assert row['delivered'] is False and row['reason']=='glance_reference_too_large'
    assert all(entry.render_core() not in prompt for entry in answer.entries)
    assert all(condition not in prompt for entry in answer.entries for condition in entry.conditions)
    snapshot=reference_inputs_from_delivery(ctx['language_reference_delivery'],ctx['language_reference_answers'])
    assert snapshot is None
    assert not review_has_current_foundation({'reference_inputs':snapshot},source=ctx['source'],file='unit.js')
    assert ctx['triage_bucket']=='glance' and 'Answer in one sentence' in prompt


def test_glance_without_reference_keeps_original_minimal_packet():
    ctx=context();ctx.pop('language_reference_answers')
    prompt=format_context_for_prompt(ctx,budget_limit=500)
    assert estimate_tokens(prompt)<=500 and 'Language reference' not in prompt
    assert ctx.get('language_reference_delivery',[])==[]
    assert 'Answer in one sentence' in prompt


@pytest.mark.parametrize('budget,has_reference,model_cap,expected',[
    (500,False,20000,500),
    (500,True,20000,1024),
    (128,True,20000,128),
    (500,True,700,700),
])
def test_review_budget_policy_never_exceeds_smaller_explicit_or_model_cap(
        monkeypatch,budget,has_reference,model_cap,expected):
    import core.llm.prompt_budget as prompt_budget
    import core.audit.llm_review as review
    monkeypatch.setattr(prompt_budget,'context_budget_for_model',lambda *a,**k:model_cap)
    monkeypatch.setattr(review,'_lang_correction',lambda *a,**k:1.0)
    ctx=context();ctx['triage_token_budget']=budget
    if not has_reference:ctx.pop('language_reference_answers')
    assert _prompt_budget(ctx,'bounded system')==expected
