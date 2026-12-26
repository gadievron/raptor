"""Known native char values must not satisfy a String reference cast."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder
from core.analysis import value_set_java as tables


@pytest.fixture(autouse=True)
def _original_sources():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    assert Path(tables.__file__).resolve() == root / 'core/analysis/value_set_java.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_BOXED_CHAR_ARRAY_ROOT','ANALYSIS_BOXED_CHAR_ARRAY_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial boxed-char array diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _resolve(declaration, expression='(java.lang.String) box[0]', extra=''):
    source = 'class C { void m() {\n' + declaration + '\n' + extra + '\nObject result = ' + expression + ';\n} }\n'
    parser = folder._parser()
    assert parser is not None, 'original retained Java grammar required'
    tree = parser.parse(source.encode('utf-8'))
    assert not tree.root_node.has_error, source
    table = tables.ArrayTableIndex(source, (1,source.count('\n')+1))
    assert table.ok
    resolver = tables.build_table_resolver(source, (1,source.count('\n')+1))
    assert resolver is not None
    pending = [tree.root_node]
    result = None
    while pending:
        node = pending.pop()
        if node.type == 'variable_declarator':
            name = node.child_by_field_name('name')
            if name is not None and name.text == b'result':
                result = node.child_by_field_name('value')
        pending.extend(node.named_children)
    assert result is not None and result.text == expression.encode('utf-8')
    return folder.fold_expr(result,lambda _name,_depth:folder.REFUSE,array_resolver=resolver),table


@pytest.mark.parametrize('declaration', [
    "Object[] box={'x'};",
    "java.io.Serializable[] box={'x'};",
    "Comparable<?>[] box={'x'};",
    "Object[] box=new Object[]{'x'};",
    "var box=new Object[]{'x'};",
    "Object[] box={(true ? 'x' : 'y')};",
    "Object[] box={(('x'))};",
])
def test_boxed_character_reference_element_cannot_prove_string_cast(declaration):
    actual,index = _resolve(declaration)
    assert actual is folder.REFUSE
    # The original raw array API still retains this literal table.
    assert index.elements('box') is not None


@pytest.mark.parametrize('declaration', [
    'Object[] box={"x"};',
    'java.io.Serializable[] box={"x"};',
    'Object[] box=new Object[]{"x"};',
    'var box=new Object[]{"x"};',
    "Object[] box={String.valueOf('x')};",
    'Object[] box={""+\'x\'};',
])
def test_real_string_reference_values_keep_original_cast_content(declaration):
    actual,index = _resolve(declaration)
    assert type(actual) is str and actual == 'x'
    assert index.elements('box') is not None


def test_primitive_char_and_integer_table_reads_remain_qualified():
    actual,index = _resolve("char[] box={'x'};",'box[0]')
    assert isinstance(actual,str) and actual == 'x'
    assert index.elements('box') is not None
    actual,index = _resolve('int[] box={128};','box[0]')
    assert type(actual) is int and actual == 128
    assert index.elements('box') is not None


@pytest.mark.parametrize('declaration,extra', [
    ('Object unknown=new Object(); Object[] box={unknown};',''),
    ('Object[] box={"x"};','Object[] alias=box;'),
    ('Object[] box={"x"};','box[0]="y";'),
])
def test_unknown_alias_and_write_refusals_preserved(declaration,extra):
    actual,_index = _resolve(declaration,extra=extra)
    assert actual is folder.REFUSE


def test_boxed_integer_reference_equality_remains_unknown():
    actual,_index = _resolve('Integer[] box={128,128};','box[0] == box[1]')
    assert actual is folder.REFUSE


@pytest.mark.parametrize('expression', [
    "(java.lang.String) String.valueOf('x')",
    '(java.lang.String) (""+\'x\')',
    '(java.lang.String) "x"',
])
def test_actual_string_producing_char_carriers_keep_string_cast(expression):
    actual,_index = _resolve('Object[] box={"unused"};',expression)
    assert type(actual) is str and actual == 'x'
