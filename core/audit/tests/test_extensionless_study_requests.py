"""Explicit script study keeps source binding and duplicate refusal."""

import pytest

from core.audit.knowledge_study import _prepare
from core.audit.tests.test_unicode_study_requests import _case, _packet, _requests
from core.concepts import lang_resolve
from core.inventory.extractors import _ts_parser_for


@pytest.mark.parametrize('source,language', [
    ('#!/usr/bin/env python3\ndef helper():\n    return 1\ndef Caller():\n    return helper()\n', 'python'),
    ('<?php\nfunction helper() { return 1; }\nfunction Caller() { helper(); }\n', 'php'),
], ids=['python', 'php'])
def test_explicit_script_reaches_current_bound_study(tmp_path, source, language):
    if language == 'php' and _ts_parser_for('php') is None:
        pytest.skip('PHP grammar required for exact origin spans')
    root, origin, runtime, config = _case(tmp_path, source, 'launcher')
    requests = _requests(origin, ['helper'])
    plan = _prepare(requests, runtime, config)
    assert not plan.unavailable
    packet = _packet(requests, runtime, plan)
    assert [subject.subject for subject in packet.subjects] == ['helper']
    assert runtime.bindings.admit_inputs(packet.materials) == (
        True, 'source_fragments_unchanged; explanation_remains_untrusted')
    assert any(material.name == 'helper' and 'return 1' in material.text
               for material in packet.materials)
    (root / 'launcher').write_text(source + '\n')
    assert runtime.bindings.admit_inputs(packet.materials) == (False, 'study_material_changed')


def test_duplicate_regex_declarations_in_explicit_script_are_refused(tmp_path, monkeypatch):
    source = ('#!/usr/bin/env python3\nclass Twice:\n    pass\n'
              'class Twice:\n    pass\ndef Caller():\n    return Twice()\n')
    root, origin, runtime, config = _case(tmp_path, source, 'launcher')
    # Exercise the existing type/constant fallback, which yields its first
    # match; the typed producer must still account for both declarations.
    monkeypatch.setattr(lang_resolve, 'extract_items', lambda *args, **kwargs: [])
    legacy = lang_resolve.resolve_identifiers(root, ['Twice'], files=[root / 'launcher'])
    assert len(legacy.items) == 1 and legacy.items[0].name == 'Twice'
    requests = _requests(origin, ['Twice'])
    plan = _prepare(requests, runtime, config)
    key = requests[0].request_id
    assert plan.unavailable[key] == 'source_subject_unresolved_in_bounded_scope'
    assert not plan.request_items[key]
