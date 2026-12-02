"""Declaration roles agree across planning, site binding and reporting."""

import pytest

from core.audit.gaps import compute_gaps, gap_for_site
from core.audit.orchestrator import _reviewable_item_count
from core.coverage.store import CoverageStore
from core.coverage.store_summary import store_view


@pytest.mark.parametrize('language,path', [('c', 'api.h'), ('cpp', 'api.hpp'),
                                         ('csharp', 'Api.cs'), ('swift', 'api.swift'),
                                         ('go', 'api.go'), ('typescript', 'api.ts')])
def test_layout_roles_are_reviewable_without_enabling_class_shells(tmp_path, language, path):
    items = [dict(name=name, kind='class', declaration_role=role,
                  line_start=line, line_end=line + 1)
             for line, (name, role) in enumerate([
                 ('Api', 'layout'), ('Handle', 'alias'), ('Access', 'contract'),
                 ('Shell', 'container'), ('Legacy', ''),
             ], 1)]
    checklist = {'files': [{'path': path, 'language': language, 'items': items}]}
    expected = {'Api', 'Handle', 'Access'}
    assert {g['name'] for g in compute_gaps(checklist, [])} == expected
    assert _reviewable_item_count(checklist) == 3
    view = store_view(CoverageStore(tmp_path / 'coverage.json'), checklist)
    assert view['llm_reviewable'] == 3
    assert {g['function'] for g in view['llm_gap_functions']} == expected
    # Exact, non-overlapping sites bind to the same default-reviewable units.
    separate = {'files': [{'path': path, 'language': language, 'items': [items[0]]}]}
    assert gap_for_site(separate, path, 1)['name'] == 'Api'
    shell = {'files': [{'path': path, 'language': language, 'items': [items[3]]}]}
    assert gap_for_site(shell, path, 4) is None
    for selection in ({'none'}, {'-class'}, {'top_level'}):
        assert compute_gaps(checklist, [], include_kinds=selection) == []
        assert _reviewable_item_count(checklist, selection) == 0
    assert len(compute_gaps(checklist, [], include_kinds={'class'})) == 5



@pytest.mark.parametrize('role', [[], {}, True, 12, None])
def test_malformed_role_does_not_crash_or_enable_a_class(role):
    checklist = {'files': [{'path': 'api.c', 'language': 'c', 'items': [
        {'name': 'S', 'kind': 'class', 'declaration_role': role, 'line_start': 1, 'line_end': 2},
    ]}]}
    assert compute_gaps(checklist, []) == []
    assert _reviewable_item_count(checklist) == 0


def test_explicit_rust_container_is_not_a_legacy_type_default():
    checklist = {'files': [{'path': 'api.rs', 'language': 'rust', 'items': [
        {'name': 'Shell', 'kind': 'class', 'declaration_role': 'container', 'line_start': 1, 'line_end': 2},
    ]}]}
    assert compute_gaps(checklist, []) == []
    assert _reviewable_item_count(checklist) == 0
    assert len(compute_gaps(checklist, [], include_kinds={'class'})) == 1
