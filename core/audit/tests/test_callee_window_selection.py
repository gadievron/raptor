"""Bounded callee excerpts disclose omissions and preserve source coordinates."""

import pytest

from core.audit.context import _enrich_callees_with_source, format_context_for_prompt


def _fixture(tmp_path, count=60, end=60):
    path = tmp_path / 'lib.c'
    path.write_bytes(''.join(f'original-line-{i}\n' for i in range(1,count+1)).encode())
    callee = dict(name='helper', file='lib.c', line_start=1)
    inventory = dict(files=[dict(path='lib.c',items=[dict(name='helper',line_start=1,line_end=end)])])
    return path, callee, inventory


def test_measured_end_gets_bounded_head_tail_and_explicit_gap(tmp_path):
    _, callee, inventory = _fixture(tmp_path)
    _enrich_callees_with_source([callee], tmp_path, inventory, max_lines=20)
    text = callee['source_snippet']
    assert len(text.splitlines()) == 20
    assert '   1  original-line-1' in text
    assert '  60  original-line-60' in text
    assert 'original-line-11' not in text
    assert 'lines 11-51 omitted; bounded excerpt' in text
    prompt = format_context_for_prompt(dict(file='caller.c',function='caller',source='void caller(){}',line_start=1,line_end=1,callees=[callee]))
    assert 'bounded excerpts' in prompt
    assert 'lines 11-51 omitted' in prompt


def test_unknown_end_keeps_original_prefix_without_guessed_tail(tmp_path):
    _, callee, _ = _fixture(tmp_path)
    _enrich_callees_with_source([callee], tmp_path, None, max_lines=20)
    assert 'original-line-20' in callee['source_snippet']
    assert 'original-line-60' not in callee['source_snippet']
    assert 'omitted' not in callee['source_snippet']


def test_stale_measured_end_cannot_fabricate_tail(tmp_path):
    _, callee, inventory = _fixture(tmp_path,count=15)
    _enrich_callees_with_source([callee], tmp_path, inventory,max_lines=20)
    assert 'source_snippet' not in callee


@pytest.mark.parametrize('budget',[1,2,3,4,5,10,20])
def test_remaining_total_budget_includes_gap_line(tmp_path,budget):
    _, callee, inventory = _fixture(tmp_path)
    _enrich_callees_with_source([callee],tmp_path,inventory,max_lines=20,max_total_lines=budget)
    assert len(callee['source_snippet'].splitlines()) <= budget


def test_small_complete_callee_has_no_artificial_gap(tmp_path):
    _, callee, inventory = _fixture(tmp_path,count=10,end=10)
    _enrich_callees_with_source([callee],tmp_path,inventory,max_lines=20)
    assert len(callee['source_snippet'].splitlines()) == 10
    assert 'omitted' not in callee['source_snippet']


def test_foreign_callee_still_refused(tmp_path):
    root=tmp_path/'target';root.mkdir()
    outside=tmp_path/'foreign.c';outside.write_text('foreign secret\n')
    (root/'link.c').symlink_to(outside)
    callee=dict(file='link.c',name='helper',line_start=1)
    inventory=dict(files=[dict(path='link.c',items=[dict(name='helper',line_start=1,line_end=100)])])
    _enrich_callees_with_source([callee],root,inventory)
    assert 'source_snippet' not in callee


@pytest.mark.parametrize('budget',[1,5,20])
def test_real_header_index_obeys_the_same_total_budget(tmp_path,budget):
    header = tmp_path/'api.h'
    header.write_text('static inline int helper(int value) {\n' + '    value += 1;\n'*24 + '    return value;\n}\n')
    callees=[dict(file='(external)',name='helper',line_start=0)]
    _enrich_callees_with_source(callees,tmp_path,None,max_lines=20,max_total_lines=budget)
    assert callees[0]['file']=='api.h'
    assert len(callees[0]['source_snippet'].splitlines()) <= budget
    if budget>1:
        assert 'bounded excerpt' in callees[0]['source_snippet']


@pytest.mark.parametrize('span',[0,-1])
def test_nonpositive_span_cannot_expand_header_budget(tmp_path,span):
    (tmp_path/'api.h').write_text('static inline int helper(int value) { return value; }\n')
    callee=dict(file='(external)',name='helper',line_start=0)
    _enrich_callees_with_source([callee],tmp_path,None,max_lines=span,max_total_lines=10)
    assert 'source_snippet' not in callee
