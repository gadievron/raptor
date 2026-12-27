"""Prospective same-unit source-type identity, not an import requirement."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import java_source_summaries as summaries
from core.dataflow.extension_pack import ROLE_SOURCE


@pytest.fixture(autouse=True)
def _original_module_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(summaries.__file__).resolve()
    assert actual == root / "core/analysis/java_source_summaries.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_SOURCE_SEED_TYPE_ROOT", "ANALYSIS_SOURCE_SEED_TYPE_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial source-seed type diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _constant_type(seed):
    return ('final class ' + seed + ' {\n'
            ' java.lang.String getParameter(java.lang.String key) { return "fixed"; }\n}\n')


def _parameter_wrapper(request_type):
    return ('class Wrapper {\n java.lang.String grab(' + request_type + ' req, java.lang.String key) {\n'
            '  return req.getParameter(key);\n }\n}\n')


def _field_wrapper(request_type):
    return ('class Wrapper {\n private ' + request_type + ' req;\n'
            ' Wrapper(' + request_type + ' input) { this.req = input; }\n'
            ' java.lang.String read(java.lang.String key) {\n'
            '  return this.req.getParameter(key);\n }\n}\n')


def _case(seed, mode):
    suffix = 'servlet.http.' + seed if seed == 'HttpServletRequest' else 'servlet.' + seed
    base = 'package demo;\n'
    expected = [("Wrapper", "grab", 2, '(' + seed + ',String)', "param")]
    sites = [('grab', 'return req.getParameter(key);')]
    if mode == 'local-param':
        source = base + _constant_type(seed) + _parameter_wrapper(seed)
        expected = []
    elif mode == 'local-field':
        source = base + _constant_type(seed) + _field_wrapper(seed)
        expected = []
        sites = [('read', 'return this.req.getParameter(key);')]
    elif mode in ('import-javax', 'import-jakarta'):
        platform = mode.split('-')[1]
        source = base + 'import ' + platform + '.' + suffix + ';\n' + _parameter_wrapper(seed)
    elif mode in ('fqn-javax-param', 'fqn-jakarta-param'):
        platform = mode.split('-')[1]
        source = base + _constant_type(seed) + _parameter_wrapper(platform + '.' + suffix)
    elif mode in ('fqn-javax-field', 'fqn-jakarta-field'):
        platform = mode.split('-')[1]
        source = base + _constant_type(seed) + _field_wrapper(platform + '.' + suffix)
        expected = [("Wrapper", "read", 1, '(String)', "field")]
        sites = [('read', 'return this.req.getParameter(key);')]
    elif mode == 'legacy-bare':
        # Preserve the existing vocabulary-only legacy policy. No new claim
        # that an absent import authenticates a platform class is made here.
        source = base + _parameter_wrapper(seed)
    elif mode == 'nonvisible-nested-sibling':
        source = (base + 'import javax.' + suffix + ';\nclass Unrelated {\n static '
                  + _constant_type(seed) + '}\n' + _parameter_wrapper(seed))
    else:
        assert mode == 'parameter-overrides-field'
        source = (base + 'import javax.' + suffix + ';\n'
                  'final class Other { java.lang.String getParameter(java.lang.String key) { return "fixed"; } }\n'
                  'class Wrapper {\n private ' + seed + ' request;\n'
                  ' Wrapper(' + seed + ' input) { this.request = input; }\n'
                  ' java.lang.String grab(Other request, java.lang.String key) {\n'
                  '  return request.getParameter(key);\n }\n'
                  ' java.lang.String read(java.lang.String key) {\n'
                  '  return this.request.getParameter(key);\n }\n}\n')
        expected = [("Wrapper", "read", 1, '(String)', "field")]
        sites = [('grab', 'return request.getParameter(key);'),
                 ('read', 'return this.request.getParameter(key);')]
    return source, expected, sites


@pytest.mark.parametrize('seed', ['HttpServletRequest', 'ServletRequest'])
@pytest.mark.parametrize('mode', [
    'local-param', 'local-field', 'import-javax', 'import-jakarta',
    'fqn-javax-param', 'fqn-jakarta-param', 'fqn-javax-field', 'fqn-jakarta-field',
    'legacy-bare', 'nonvisible-nested-sibling', 'parameter-overrides-field',
])
def test_visible_user_type_does_not_authenticate_platform_source(seed, mode):
    source, expected, sites = _case(seed, mode)
    # The APIs have no source-site field. Pin each authored physical return
    # statement and its named method as fixture evidence, not a fabricated site.
    for method, statement in sites:
        assert method + '(' in source
        lines = [line for line in source.split('\n') if line.strip() == statement]
        assert len(lines) == 1, (method, statement)
    result = summaries._derive_source_summaries(source)
    assert result.refusals.get('parser_unavailable', 0) == 0, 'authentic retained Java grammar required'
    actual = sorted((item.owner, item.name, item.arity, item.signature, item.via)
                    for item in result.summaries)
    assert actual == sorted(expected)
    assert all(item.package == 'demo' for item in result.summaries)
    rows = summaries.rows_from_source_summaries(result.summaries)
    expected_rows = sorted(('demo', owner, method, signature)
                           for owner, method, _arity, signature, _via in expected)
    assert sorted((row.namespace, row.type_name, row.name, row.signature) for row in rows) == expected_rows
    assert all(row.role == ROLE_SOURCE and row.provenance == 'mechanical'
               and row.access_output == 'ReturnValue' and row.model_kind == 'remote'
               and row.subtypes is False for row in rows)
