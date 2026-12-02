"""Caller context uses the inventory's source-content routing contract."""

import pytest

from core.audit.caller_review_context import (
    register_caller_context_requests,
    resolve_caller_context,
    validate_caller_context,
)
from core.audit.knowledge_requests import KnowledgeOrigin
from core.audit.refutation_source import capture_source_identity
from core.inventory import build_inventory
from core.inventory.extractors import _ts_parser_for


_CASES = {
    'cpp': ('api.h', 'callee.cpp',
            'int callee(int x) { return x + 1; }\n',
            'int callee(int x);\nnamespace Api {\nclass Context {\npublic:\n'
            'static int caller(int x) {\n    return callee(x);\n}\n};\n}\n'),
    'php': ('api.inc', 'callee.php',
            '<?php\nfunction callee($x) { return $x + 1; }\n',
            '<?php\nfunction caller($x) {\n    return callee($x);\n}\n'),
    'c': ('api.h', 'callee.c',
          'int callee(int x) { return x + 1; }\n',
          'int callee(int x);\nint caller(int x) {\n    return callee(x);\n}\n'),
}


def _current_case(tmp_path, language):
    if _ts_parser_for(language) is None:
        pytest.skip(f'{language} grammar unavailable')
    root = tmp_path / 'source'
    root.mkdir()
    file, callee_file, callee_source, caller_source = _CASES[language]
    (root / callee_file).write_text(callee_source)
    (root / file).write_text(caller_source)
    inventory = build_inventory(str(root), str(tmp_path / 'inventory'), parallel=False)
    measured = next(entry for entry in inventory['files'] if entry['path'] == file)
    assert measured['language'] == language
    caller = next(item for item in measured['items']
                  if item['name'] == 'caller' and item['kind'] == 'function')
    callee = next(item for entry in inventory['files'] if entry['path'] == callee_file
                  for item in entry['items'] if item['name'] == 'callee'
                  and item['kind'] == 'function')
    lines = callee_source.splitlines()
    excerpt = '\n'.join(lines[callee['line_start'] - 1:callee['line_end']])
    identity = capture_source_identity(root, callee_file, excerpt=excerpt,
                                       line_start=callee['line_start'])
    assert identity is not None
    origin = KnowledgeOrigin('current-source-review', callee_file, 'callee',
                             callee['line_start'], callee['line_end'], identity)
    registered = register_caller_context_requests({'caller_context_requests': [{
        'file': file, 'function': 'caller', 'line_start': caller['line_start'],
        'reason': 'Inspect the caller implementation and its argument handling.',
    }]}, origin)
    assert not registered.rejected and len(registered.accepted) == 1
    return root, registered.accepted[0], inventory, caller_source, caller


@pytest.mark.parametrize('language', ['cpp', 'php', 'c'])
def test_current_caller_content_refinement(tmp_path, language):
    root, request, inventory, source, caller = _current_case(tmp_path, language)
    answer = resolve_caller_context(request, root, inventory)
    assert answer.status == 'ready', answer.reason
    assert answer.material is not None
    expected = '\n'.join(source.splitlines()[caller['line_start'] - 1:caller['line_end']])
    assert answer.material.source == expected
    assert answer.material.line_start == caller['line_start']
    assert answer.material.line_end == caller['line_end']
    assert answer.origin is request.origin
    assert validate_caller_context(answer, root) == (True, '')


@pytest.mark.parametrize('language', ['cpp', 'php'])
def test_refined_caller_material_still_rejects_changed_source(tmp_path, language):
    root, request, inventory, source, _caller = _current_case(tmp_path, language)
    answer = resolve_caller_context(request, root, inventory)
    assert answer.status == 'ready', answer.reason
    (root / request.caller_file).write_text(source.replace('return callee', 'return 1 + callee'))
    assert validate_caller_context(answer, root) == (False, 'caller_excerpt_changed')


def test_refined_header_parse_errors_are_not_promoted(tmp_path):
    root, request, inventory, source, _caller = _current_case(tmp_path, 'cpp')
    (root / request.caller_file).write_text(source.replace('namespace Api {', 'namespace Api ??? {'))
    answer = resolve_caller_context(request, root, inventory)
    assert answer.status == 'unavailable'
    assert answer.reason == 'caller_definition_parse_incomplete'
    assert answer.material is None


def test_refined_header_stale_definition_is_not_promoted(tmp_path):
    root, request, inventory, source, _caller = _current_case(tmp_path, 'cpp')
    (root / request.caller_file).write_text(source.replace('int caller(', 'int renamed('))
    answer = resolve_caller_context(request, root, inventory)
    assert answer.status == 'unavailable'
    assert answer.reason == 'caller_definition_changed'
    assert answer.material is None
