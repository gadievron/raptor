"""Conditional lexical-scope reading; no target execution or inferred verdicts."""
from copy import deepcopy

import pytest
from core.audit.context import format_context_for_prompt
from core.audit.llm_review import _prompt_budget
from core.audit.reference_foundation import foundation_answers, review_has_current_foundation
from core.audit.reference_inputs import reference_inputs_from_delivery, reference_inputs_current
from core.llm.prompt_budget import estimate_tokens

OLD_IDENTITIES = {'javascript': {'id': 'javascript.dom-document-execution-context', 'version': 1, 'pack_version': 'javascript-security-2', 'sha256': '0ba0f93540336bc64a53b70f6d8eb0f4fa20128e517b45d58565f2896346d145'}, 'typescript': {'id': 'typescript.dom-document-execution-context', 'version': 1, 'pack_version': 'typescript-security-2', 'sha256': 'c2c83e9b708d53ecad595173bdae5046a9c917ab1fb4d4cc86ce4d0ae500832f'}, 'tsx': {'id': 'tsx.dom-document-execution-context', 'version': 1, 'pack_version': 'tsx-security-2', 'sha256': 'e52cdcfc4476e7e936f23e3fb0a424d73cf569f04f8c4a3a9bc3e23876e8cf12'}}

SOURCES = {
    'active': 'export function show(s) {\n document.body.innerHTML = s;\n}',
    'local': 'export function show(s) {\n const node=document.implementation.createHTMLDocument("");\n node.body.innerHTML=s;\n}',
    'returned': 'export function show(s) {\n const node=document.implementation.createHTMLDocument("");\n node.body.innerHTML=s; return node;\n}',
    'stored': 'export function show(s) {\n const node=document.implementation.createHTMLDocument("");\n node.body.innerHTML=s; globalThis.saved=node;\n}',
    'closure': 'export function show(s) {\n const node=document.implementation.createHTMLDocument("");\n node.body.innerHTML=s; return () => node;\n}',
    'rebound': 'export function show(document,s) {\n const node=document.implementation.createHTMLDocument("");\n node.body.innerHTML=s;\n}',
    # Deliberately incomplete snippet: reference must remain conditional and
    # must not promote this text to a complete-function nonescape proof.
    'fragment': 'const node=document.implementation.createHTMLDocument("");\nnode.body.innerHTML=s;',
}

@pytest.mark.parametrize('language,suffix',[('javascript','.js'),('javascript','.jsx'),('typescript','.ts'),('tsx','.tsx')])
@pytest.mark.parametrize('variant',list(SOURCES))
def test_actual_glance_formatter_delivers_whole_conditional_escape_note(language,suffix,variant):
    source=SOURCES[variant];file='unit'+suffix
    answers=foundation_answers(language,request_id='owned-scope',file=file,source=source)
    ctx={'file':file,'function':'show','line_start':1,'line_end':len(source.splitlines()),
         'source':source,'language':language,'model':'anthropic/claude-haiku-4-5-20251001',
         'triage_bucket':'glance','triage_token_budget':500,'language_reference_answers':answers}
    before=deepcopy(ctx)
    budget=_prompt_budget(ctx,'bounded system')
    assert budget<=1024
    text=format_context_for_prompt(ctx,budget_limit=budget)
    assert estimate_tokens(text)<=budget
    answer,=answers;entry,=answer.entries;row,=ctx['language_reference_delivery']
    assert row['delivered'] is True
    assert entry.render_core() in text and all(c in text for c in entry.conditions)
    assert entry.version==2 and answer.pack_version==language+'-security-3'
    assert 'calling it does not expose lexical locals' in text
    assert 'Scope exit is not escape' in text
    assert 'do not assume a fragment is complete' in text
    assert 'innerHTML-created script elements do not execute by default' in text
    assert 'event handlers can execute' in text and 'Trusted Types' in text
    assert ctx['source']==before['source'] and ctx['triage_bucket']=='glance'
    assert row['answer_status']=='needs_target_facts' and row['correspondence_ids']==[]
    snapshot=reference_inputs_from_delivery(ctx['language_reference_delivery'],answers)
    assert reference_inputs_current(snapshot)
    assert review_has_current_foundation({'reference_inputs':snapshot},source=source,file=file)
    old={'version':1,'role':'review-reference-inputs','complete':True,'entries':[OLD_IDENTITIES[language]]}
    assert not reference_inputs_current(old)
    assert not review_has_current_foundation({'reference_inputs':old},source=source,file=file)
