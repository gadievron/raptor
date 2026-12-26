"""An alien class named String is not the documented identity cast."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_CAST_EXPECTED_ROOT', 'ANALYSIS_CAST_FOLD_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty qualified cast diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _node(expression):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    source = 'class C { void m() { Object result = ' + expression + '; } }'
    tree = parser.parse(source.encode())
    assert not tree.root_node.has_error, expression
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == 'variable_declarator':
            name = node.child_by_field_name('name')
            if name is not None and name.text == b'result':
                value = node.child_by_field_name('value')
                assert value is not None
                return value
        stack.extend(node.named_children)
    pytest.fail('original parser must retain expression')


def _fold(expression, values=None, *, allow_taint_free=False):
    table = values or {}
    return folder.fold_expr(
        _node(expression), lambda name, _depth: table.get(name, folder.REFUSE),
        allow_taint_free=allow_taint_free,
    )


@pytest.mark.parametrize('target', ['foreign.String', 'other.lang.String',
                                    'user.java.lang.String', 'foreign.String<Value>'])
def test_alien_qualified_string_name_cannot_preserve_a_known_java_string(target):
    assert _fold('(' + target + ') value', {'value': 'known'}) is folder.REFUSE


@pytest.mark.parametrize('target', ['foreign.String', 'other.lang.String'])
def test_alien_cast_cannot_select_a_known_branch_or_string_consumer(target):
    receiver = '((' + target + ') value)'
    assert _fold(receiver + '.equals("known") ? "selected" : unknown',
                 {'value': 'known'}) is folder.REFUSE
    assert _fold(receiver + '.length()', {'value': 'known'}) is folder.REFUSE


@pytest.mark.parametrize('target', ['foreign.String', 'other.lang.String'])
@pytest.mark.parametrize('allow', [False, True])
def test_alien_cast_cannot_preserve_abstract_taint_freedom(target, allow):
    assert _fold('(' + target + ') value', {'value': folder.TAINT_FREE},
                 allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize('target', ['foreign.String', 'foreign.String<Value>'])
def test_original_index_local_object_rhs_does_not_authenticate_alien_target(target):
    source = ('class C { void m() {\n'
              'Object value = "known";\n'
              'Object result = (' + target + ') value;\n'
              '} }')
    index = folder.JavaConstIndex(source, (1, 4))
    assert index.ok
    value_node = index.rhs_at(2, 'value')
    result_node = index.rhs_at(3, 'result')
    assert value_node is not None and result_node is not None
    known = folder.fold_expr(value_node, lambda _name, _depth: folder.REFUSE)
    assert type(known) is str and known == 'known'
    assert folder.fold_expr(result_node, lambda name, _depth:
                            known if name == 'value' else folder.REFUSE) is folder.REFUSE


@pytest.mark.parametrize('target', ['String', 'java.lang.String'])
@pytest.mark.parametrize('value', ['known', '', '😀'])
def test_documented_identity_cast_spellings_keep_known_string(target, value):
    result = _fold('(' + target + ') value', {'value': value})
    assert type(result) is str and result == value


@pytest.mark.parametrize('expression,expected', [
    ('((String) value).length()', 5),
    ('((java.lang.String) value).equals("known") ? "yes" : "wrong"', 'yes'),
    ('(String) "literal"', 'literal'),
    ('(java.lang.String) /* trivia */ "literal"', 'literal'),
    ('(java/* qualifier */.lang.String) value', 'known'),
    ('(java.lang/* qualifier */.String) value', 'known'),
    ('(java /* left */ . lang /* right */ . String) value', 'known'),
    ('(java// qualifier\n.lang.String) value', 'known'),
])
def test_documented_casts_preserve_literal_and_consumer_neighbors(expression, expected):
    result = _fold(expression, {'value': 'known'})
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize('target', ['String', 'java.lang.String'])
def test_documented_casts_keep_only_the_existing_opt_in_abstract_contract(target):
    assert _fold('(' + target + ') value', {'value': folder.TAINT_FREE}) is folder.REFUSE
    assert _fold('(' + target + ') value', {'value': folder.TAINT_FREE},
                 allow_taint_free=True) is folder.TAINT_FREE


@pytest.mark.parametrize('expression', [
    '(String<Value>) value', '(java.lang.String<Value>) value',
    '(@Marker String) value', '(@Marker foreign.String) value',
    '(String & java.io.Serializable) value',
    '(java.lang.String & java.io.Serializable) value',
    '(String[]) value', '(Object) value', '(java.lang.Object) value',
    '(int) value', '(long) value', '(char) value', '(boolean) value',
])
def test_unproved_generic_annotated_intersection_array_and_numeric_targets_refuse(expression):
    assert _fold(expression, {'value': 'known'}, allow_taint_free=True) is folder.REFUSE


@pytest.mark.parametrize('value', [None, True, 1, 1.0, folder.REFUSE])
@pytest.mark.parametrize('target', ['String', 'java.lang.String'])
def test_documented_target_does_not_convert_non_string_values(target, value):
    assert _fold('(' + target + ') value', {'value': value}) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('-2147483648 / -1', -2147483648), ('"ab".repeat(2)', 'abab'),
    ('"A😀B".codePointAt(1)', 128512), ('7 / -3', -2),
])
def test_current_division_repeat_and_codepoint_neighbors_stay_unchanged(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize('which,value', [(0, None), (1, None), (0, ''), (1, '')])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(folder.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()
