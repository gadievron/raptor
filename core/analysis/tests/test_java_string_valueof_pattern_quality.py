"""String.valueOf cannot borrow builtin identity from unknown pattern bindings."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_VALUEOF_PATTERN_EXPECTED_ROOT", "ANALYSIS_VALUEOF_PATTERN_FOLDER_SHA256")

def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty valueOf pattern diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]

@pytest.fixture(autouse=True)
def _real_original_origin():
    _origin()

_HANDLER = 'class Handler { java.lang.String valueOf(java.lang.String text) { return "actual"; } }'

def _source(expression, prefix="", *, members="", parameters="Object value"):
    return ('import java.lang.String;\nclass C { ' + members + ' void m(' + parameters + ') {\n' + prefix +
            '\nObject result = ' + expression + ';\n} }\n' + _HANDLER)

def _at(source, *, abstract=False, raw=False):
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    assert index.ok, 'authentic Java grammar required; unavailable not a pass'
    line = source[:source.index('Object result')].count('\n') + 1
    rhs = index.rhs_at(line, 'result')
    assert rhs is not None
    if raw:
        return folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, allow_taint_free=abstract)
    # No fabricated reaching-definitions backend; literal arguments need none.
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=abstract)


@pytest.mark.parametrize('raw', [False, True])
@pytest.mark.parametrize('abstract', [False, True])
def test_terminating_guard_cannot_promote_handler_receiver_as_builtin(raw, abstract):
    source = _source('String.valueOf("wrong")', 'if (!(value instanceof Handler String)) return;')
    assert _at(source, abstract=abstract, raw=raw) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'String.valueOf("wrong").equals("wrong") ? "selected" : "other"',
    'String.valueOf(System.getenv("PUBLIC_VALUE"))',
    'String.valueOf("wrong") == "wrong"',
])
def test_branch_abstract_and_reference_consumers_do_not_gain_unproved_identity(expression):
    source = _source(expression, 'if (!(value instanceof Handler String)) return;')
    assert _at(source, abstract=True) is folder.REFUSE


@pytest.mark.parametrize('wrapper', [
    'Runnable action = () -> {\n%s\n};',
    'class Nested { void nested() {\n%s\n} }',
])
def test_active_enclosing_pattern_capture_is_not_missed_in_nested_body(wrapper):
    statement = 'Object result = String.valueOf("wrong");'
    source = ('import java.lang.String;\nclass C { void m(Object value) {\n'
              'if (!(value instanceof Handler String)) return;\n' + wrapper % statement + '\n} }\n' + _HANDLER)
    assert _at(source) is folder.REFUSE


@pytest.mark.parametrize('raw', [False, True])
@pytest.mark.parametrize('expression, expected', [('String.valueOf("known")', 'known'), ('String.valueOf("é")', 'é'), ('String.valueOf(true)', 'true'), ('String.valueOf(17)', '17')])
def test_ordinary_raw_and_indexed_valueof_positives_remain(expression, expected, raw):
    assert _at(_source(expression), raw=raw) == expected


def test_other_ascii_pattern_name_does_not_shadow_builtin_String():
    source = _source('String.valueOf("known")', 'if (!(value instanceof Handler other)) return;')
    assert _at(source) == 'known'


@pytest.mark.parametrize('unrelated', [
    'Runnable action = () -> { if (!(value instanceof Handler String)) return; };',
    'class Nested { void nested(Object x) { if (!(x instanceof Handler String)) return; } }',
    '{ if (value instanceof Handler String) { String.valueOf("ignored"); } }',
])
def test_separate_lexical_body_pattern_cannot_poison_outer_builtin_positive(unrelated):
    assert _at(_source('String.valueOf("known")', unrelated)) == 'known'


def test_existing_direct_field_and_source_class_refusals_remain():
    assert _at(_source('String.valueOf("wrong")', members='Handler String = new Handler();')) is folder.REFUSE
    nested = 'static class String { static java.lang.String valueOf(java.lang.String s) { return "actual"; } }'
    assert _at(_source('String.valueOf("wrong")', members=nested)) is folder.REFUSE


def test_unrelated_string_methods_not_widened_or_blocked_by_new_veto():
    source = _source('"known".startsWith("k")', 'if (!(value instanceof Handler String)) return;')
    assert _at(source) is True


def test_reference_equality_and_unknown_arguments_stay_unknown():
    assert _at(_source('String.valueOf("known") == "known"')) is folder.REFUSE
    assert _at(_source('String.valueOf(unknown)')) is folder.REFUSE


@pytest.mark.parametrize('declaration', [r'Handler \u0053tring = new Handler();', r'// hidden\u000a Handler String = new Handler();'])
def test_raw_preprocessing_shadow_uncertainty_refuses(declaration):
    source = _source('String.valueOf("wrong")', members=declaration + '\n')
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    if not index.ok:
        assert folder.fold_expr_at(None, None, None, index) is folder.REFUSE
        return
    assert _at(source) is folder.REFUSE


def test_source_and_scan_cap_exhaustion_is_unknown():
    source = _source('String.valueOf("known")', '/*' + 'x' * 65536 + '*/')
    assert _at(source) is folder.REFUSE
    source = _source('String.valueOf("known")', ';' * 4200)
    assert _at(source) is folder.REFUSE


def test_optional_diagnostics(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()

@pytest.mark.parametrize('which', [0, 1])
def test_partial_diagnostics_refuse(monkeypatch, which):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PINS[which], 'partial')
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()



def _raw_actual_call(source, exact_call):
    parser = folder._parser()
    assert parser is not None, 'authentic Java grammar required'
    tree = parser.parse(source.encode())
    assert not tree.root_node.has_error
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type == 'method_invocation' and node.text == exact_call.encode():
            return folder.fold_expr(node, lambda _name, _depth: folder.REFUSE)
        pending.extend(node.named_children)
    pytest.fail('actual method call must remain in original source tree')


def test_raw_original_api_field_ternary_pattern_cannot_borrow_builtin_identity():
    source = ('import java.lang.String;\nclass C { Object value = new Handler();\n'
              'Object result = value instanceof Handler String ? String.valueOf("wrong") : "fallback";\n}\n' + _HANDLER)
    # JavaConstIndex deliberately does not serve field RHS as localdefs. The
    # original public rawfolder still accepts this authentic expression leaf.
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    assert index.ok and index.rhs_at(3, 'result') is None
    assert _raw_actual_call(source, 'String.valueOf("wrong")') is folder.REFUSE


def test_unrelated_field_pattern_does_not_poison_method_builtin_positive():
    members = ('Object fieldValue = new Handler(); '
               'Object other = fieldValue instanceof Handler String ? String.valueOf("ignored") : "fallback";')
    assert _at(_source('String.valueOf("known")', members=members)) == 'known'


def test_unrelated_ascii_field_pattern_name_preserves_truearm_builtin_call():
    source = ('import java.lang.String;\nclass C { Object value = new Handler();\n'
              'Object result = value instanceof Handler other ? String.valueOf("known") : "fallback";\n}\n' + _HANDLER)
    assert _raw_actual_call(source, 'String.valueOf("known")') == 'known'
