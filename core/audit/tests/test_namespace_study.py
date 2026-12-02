"""Namespace study requests bind physical declarations without collision winners."""

import pytest

from core.audit.knowledge_study import _prepare
from core.audit.tests.test_unicode_study_requests import _case, _packet, _requests
from core.concepts.lang_resolve import merge_into_study_list, resolve_identifiers
from core.inventory.extractors import _ts_parser_for


_CASES = [
    pytest.param('owned.cpp', 'cpp',
                 'namespace A {\nint helper() { return 1; }\n}\n'
                 'namespace B {\nint helper() { return 2; }\n'
                 'void Caller() { helper(); }\n}\n',
                 'A::helper', id='cpp'),
    pytest.param('owned.php', 'php',
                 '<?php\nnamespace A {\nfunction helper() { return 1; }\n}\n'
                 'namespace B {\nfunction helper() { return 2; }\n'
                 'function Caller() { helper(); }\n}\n',
                 'A.helper', id='php'),
    pytest.param('owned.cs', 'csharp',
                 'namespace A { class C {\nint helper() { return 1; }\n} }\n'
                 'namespace B { class C {\nint helper() { return 2; }\n'
                 'void Caller() { helper(); }\n} }\n',
                 'A.C.helper', id='csharp'),
]


@pytest.mark.parametrize('file,language,source,subject', _CASES)
def test_qualified_namespace_subject_reaches_bound_current_source(tmp_path, file, language, source, subject):
    if _ts_parser_for(language) is None:
        pytest.skip(f'{language} grammar required')
    root, origin, runtime, config = _case(tmp_path, source, file)
    requests = _requests(origin, [subject])
    plan = _prepare(requests, runtime, config)
    assert not plan.unavailable
    assert len(plan.items) == 1
    item, = plan.items
    assert item.definition_id
    assert item.qualified_name == subject.replace('::', '.')
    assert 'return 1' in item.definition and 'return 2' not in item.definition
    packet = _packet(requests, runtime, plan)
    assert runtime.bindings.admit_inputs(packet.materials) == (
        True, 'source_fragments_unchanged; explanation_remains_untrusted')
    (root / file).write_text(source.replace('namespace A', 'namespace Changed'))
    assert runtime.bindings.admit_inputs(packet.materials) == (False, 'study_material_changed')


@pytest.mark.parametrize('file,language,source,subject', _CASES)
def test_bare_namespace_collision_is_unavailable(tmp_path, file, language, source, subject):
    if _ts_parser_for(language) is None:
        pytest.skip(f'{language} grammar required')
    _root, origin, runtime, config = _case(tmp_path, source, file)
    requests = _requests(origin, ['helper'])
    plan = _prepare(requests, runtime, config)
    assert plan.unavailable[requests[0].request_id] == 'ambiguous_identifier_material'
    assert not plan.request_items[requests[0].request_id]


def test_same_line_namespace_declarations_survive_study_merge(tmp_path):
    if _ts_parser_for('cpp') is None:
        pytest.skip('C++ grammar required')
    path = tmp_path / 'owned.cpp'
    path.write_text('namespace A { void helper() {} } namespace B { void helper() {} }')
    result = resolve_identifiers(tmp_path, ['helper'], files=[path], include_c=True)
    assert len(result.items) == 2
    assert len({item.id for item in result.items}) == 2
    assert len({item.definition_id for item in result.items}) == 2
    assert {item.qualified_name for item in result.items} == {'A.helper', 'B.helper'}
    output = tmp_path / 'study-list.json'
    assert merge_into_study_list(output, result.items) == 2
    assert merge_into_study_list(output, result.items) == 0


def test_relative_class_subject_keeps_all_namespace_candidates(tmp_path):
    if _ts_parser_for('cpp') is None:
        pytest.skip('C++ grammar required')
    path = tmp_path / 'owned.cpp'
    path.write_text('namespace A { class C { void helper() {} }; } '
                    'namespace B { class C { void helper() {} }; }')
    relative = resolve_identifiers(tmp_path, ['C.helper'], files=[path], include_c=True)
    assert {item.qualified_name for item in relative.items} == {'A.C.helper', 'B.C.helper'}
    qualified = resolve_identifiers(tmp_path, ['A.C.helper'], files=[path], include_c=True)
    assert [item.qualified_name for item in qualified.items] == ['A.C.helper']


def test_qualified_namespace_has_no_regex_only_binding(tmp_path, monkeypatch):
    from core.concepts import lang_resolve

    path = tmp_path / 'owned.php'
    path.write_text('<?php\nnamespace B;\nclass Context {}\n')
    monkeypatch.setattr(lang_resolve, 'extract_items', lambda *args, **kwargs: [])
    result = resolve_identifiers(tmp_path, ['A.Context'], files=[path])
    assert not result.items
    assert result.unresolved[0]['name'] == 'A.Context'


def test_qualified_namespace_class_has_real_physical_source(tmp_path):
    if _ts_parser_for('php') is None:
        pytest.skip('PHP grammar required')
    from core.audit.knowledge_study import _safe_resolve
    path = tmp_path / 'owned.php'
    path.write_text('<?php namespace A { class Context {} } namespace B { class Context {} }')
    result = _safe_resolve(tmp_path, ['A.Context'], files=[path])
    item, = result.items
    assert item.name == 'Context'
    assert item.qualified_name == 'A.Context'
    assert item.definition_id


def test_ruby_uncertain_reopening_cannot_mint_qualified_subject(tmp_path):
    if _ts_parser_for('ruby') is None:
        pytest.skip('Ruby grammar required')
    path = tmp_path / 'owned.rb'
    path.write_text('module B; class A::C; def helper; end; end; end')
    result = resolve_identifiers(tmp_path, ['B.A.C.helper'], files=[path])
    assert not result.items
    assert result.unresolved


def test_qualified_caller_lookup_uses_same_physical_parser_identity():
    from core.audit.caller_review_context import _definition_reason
    source = 'namespace A { void helper(){} } namespace B { void helper(){} }'
    assert _definition_reason('owned.cpp', 'A::helper', 1, 1, source) == ''
    assert _definition_reason('owned.cpp', 'helper', 1, 1, source) == 'ambiguous_current_caller_definition'


def test_qualified_caller_context_reaches_current_bound_material(tmp_path):
    from core.audit.caller_review_context import (register_caller_context_requests,
        resolve_caller_context, validate_caller_context)
    from core.inventory import build_inventory
    source = ('namespace A {\nvoid helper(){}\n}\n'
              'namespace B {\nvoid helper(){}\nvoid Caller(){}\n}\n')
    root, origin, _runtime, _config = _case(tmp_path, source, 'owned.cpp')
    inventory = build_inventory(str(root), str(tmp_path / 'caller-inventory'), parallel=False)
    batch = register_caller_context_requests({'caller_context_requests': [
        {'file': 'owned.cpp', 'function': 'A::helper', 'line_start': 2,
         'reason': 'Review the selected namespace implementation.'}]}, origin)
    request, = batch.accepted
    answer = resolve_caller_context(request, root, inventory)
    assert answer.status == 'ready'
    assert answer.material is not None
    assert answer.material.line_start == 2
    assert validate_caller_context(answer, root) == (True, '')
