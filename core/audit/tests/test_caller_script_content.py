"""Inventoried scripts remain usable as source-bound related caller context."""

import pytest

from core.audit.caller_review_context import (
    _definition_reason,
    register_caller_context_requests,
    resolve_caller_context,
    validate_caller_context,
)
from core.audit.knowledge_requests import KnowledgeOrigin
from core.audit.refutation_source import capture_source_identity
from core.inventory import build_inventory
from core.inventory.extractors import _ts_parser_for


_SCRIPTS = {
    'python': ('#!/usr/bin/env -S python3.12 -u\n\ndef caller(value):\n    return callee(value)\n',
               'callee.py', 'def callee(value):\n    return value + 1\n'),
    'php': ('<?php\nfunction caller($value) {\n    return callee($value);\n}\n',
            'callee.php', '<?php\nfunction callee($value) { return $value + 1; }\n'),
}


@pytest.mark.parametrize('language', ['python', 'php', 'python-bom'])
def test_inventoried_script_caller_uses_captured_content(tmp_path, language):
    if language == 'php' and _ts_parser_for('php') is None:
        pytest.skip('PHP grammar unavailable')
    file = 'launcher'
    if language == 'python-bom':
        language = 'python'
        source = '\ufeffdef caller(value):\n    return callee(value)\n'
        file = 'caller.py'
        _, callee_file, callee_source = _SCRIPTS[language]
    else:
        source, callee_file, callee_source = _SCRIPTS[language]
    root = tmp_path / 'source'
    root.mkdir()
    (root / file).write_text(source)
    (root / callee_file).write_text(callee_source)
    inventory = build_inventory(str(root), str(tmp_path / 'inventory'), parallel=False)
    entry = next(entry for entry in inventory['files'] if entry['path'] == file)
    assert entry['language'] == language
    caller = next(item for item in entry['items']
                  if item['name'] == 'caller' and item['kind'] == 'function')
    callee = next(item for file in inventory['files'] if file['path'] == callee_file
                  for item in file['items'] if item['name'] == 'callee'
                  and item['kind'] == 'function')
    excerpt = '\n'.join(callee_source.splitlines()[callee['line_start'] - 1:callee['line_end']])
    identity = capture_source_identity(root, callee_file, excerpt=excerpt,
                                       line_start=callee['line_start'])
    assert identity is not None
    origin = KnowledgeOrigin('script-source-review', callee_file, 'callee',
                             callee['line_start'], callee['line_end'], identity)
    batch = register_caller_context_requests({'caller_context_requests': [{
        'file': file, 'function': 'caller', 'line_start': caller['line_start'],
        'reason': 'Read the inventoried implementation; no relationship proof is assumed.',
    }]}, origin)
    assert not batch.rejected and len(batch.accepted) == 1
    answer = resolve_caller_context(batch.accepted[0], root, inventory)
    assert answer.status == 'ready', answer.reason
    assert answer.material is not None
    assert answer.material.source == '\n'.join(source.splitlines()[
        caller['line_start'] - 1:caller['line_end']])
    assert validate_caller_context(answer, root) == (True, '')
    (root / file).write_text(source.replace('return callee', 'return 1 + callee'))
    assert validate_caller_context(answer, root) == (False, 'caller_excerpt_changed')


def test_shebang_document_does_not_acquire_a_definition_parser(tmp_path):
    source = _SCRIPTS['python'][0]
    file = tmp_path / 'notes.txt'
    file.write_text(source)
    assert _definition_reason(file.name, 'caller', 3, 4, file.read_text()) == \
        'caller_definition_parser_unavailable'


def test_unknown_interpreter_does_not_acquire_a_definition_parser():
    source = '#!/usr/bin/unknown-interpreter\ndef caller():\n    return 1\n'
    assert _definition_reason('launcher', 'caller', 2, 3, source) == \
        'caller_definition_parser_unavailable'


@pytest.mark.parametrize('source', [
    '\ufeffdef caller(:\n    return 1\n',
    '\ufeff\ufeffdef caller():\n    return 1\n',
    'def caller():\n    return "\ufeff" + )\n',
])
def test_python_signature_does_not_promote_invalid_source(source):
    assert _definition_reason('caller.py', 'caller', 1, 2, source) == \
        'caller_definition_parser_unavailable'


pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")
