"""Audit consumers retain the inventory's canonical, measured language."""

import pytest

from core.audit.context import assemble_context
from core.audit.prefilter import detect_language
from core.inventory.languages import LANGUAGE_MAP, detect_language as inventory_language


@pytest.mark.parametrize('extension', sorted(LANGUAGE_MAP))
def test_audit_language_detection_agrees_with_inventory(extension):
    assert detect_language('example' + extension) == inventory_language('example' + extension)


def test_uppercase_c_keeps_cpp_identity():
    assert detect_language('example.C') == 'cpp'


@pytest.mark.parametrize('file,language,source', [
    ('api.h', 'cpp', 'struct Api { void run() {} };\n'),
    ('worker', 'python', '#!/usr/bin/python3\ndef run(): pass\n'),
])
def test_context_uses_content_refined_checklist_language(tmp_path, file, language, source):
    (tmp_path / file).write_text(source)
    checklist = {'files': [{'path': file, 'language': language, 'items': []}]}
    ctx = assemble_context(target_path=tmp_path, file_path=file, function_name='run',
                           line_start=1, line_end=2, checklist=checklist)
    assert ctx['language'] == language



@pytest.mark.parametrize('file', ['worker.mts', 'worker.cts', 'worker.tsx'])
def test_typescript_variants_share_existing_javascript_pattern_library(file):
    from core.audit.context import _load_language_patterns
    assert _load_language_patterns(file) == _load_language_patterns('worker.js')


@pytest.mark.parametrize('file,expected', [('source.C', 'cpp'), ('source.HXX', 'cpp'),
                                          ('source.mts', 'typescript'), ('source.cts', 'typescript'),
                                          ('source.PY', 'python'), ('source.scala', None)])
def test_guard_frontend_uses_canonical_routing_without_claiming_unsupported_languages(file, expected):
    from core.audit.condition_extraction import _language_for_file
    assert _language_for_file(file) == expected


@pytest.mark.parametrize('file,source', [
    ('api.h', 'namespace Api { void run(int x) { if (x > 0) dangerous(); } }'),
    ('api.mts', 'export function run(x: number) { if (x > 0) dangerous(); }'),
])
def test_canonical_guard_routes_reach_real_sink_extraction(file, source):
    from core.audit.condition_extraction import extract_sink_guards
    guards = extract_sink_guards(source, filepath=file, sink_names={'dangerous'})
    assert len(guards) == 1 and guards[0].guards
    assert guards[0].unconditional is False


@pytest.mark.parametrize('file,source', [
    ('api.c', 'void run(int ok) { if (ok) dangerous(1); else dangerous(2); }'),
    ('api.mts', 'function run(ok: boolean) { if (ok) dangerous(1); else dangerous(2); }'),
])
def test_same_line_sink_calls_keep_branch_and_argument_identity(file, source):
    from core.audit.condition_extraction import extract_sink_guards
    sinks = extract_sink_guards(source, file, sink_names={'dangerous'})
    assert [sink.sink_args for sink in sinks] == [['1'], ['2']]
    assert [[guard.polarity for guard in sink.guards] for sink in sinks] == [['required'], ['excluded']]


@pytest.mark.parametrize('file,source', [
    ('api.c', 'void run() { if (dangerous()) harmless(); }'),
    ('api.mts', 'function run() { if (dangerous()) harmless(); }'),
])
def test_condition_cannot_protect_its_own_sink_evaluation(file, source):
    from core.audit.condition_extraction import extract_sink_guards
    sinks = extract_sink_guards(source, file, sink_names={'dangerous'})
    assert len(sinks) == 1 and sinks[0].unconditional and not sinks[0].guards
