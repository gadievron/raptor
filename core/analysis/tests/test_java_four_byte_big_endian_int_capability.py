"""Four direct signed bytes to big-endian int, without a buffer model."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _original_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_BYTEBUFFER_INT_ROOT', 'ANALYSIS_BYTEBUFFER_INT_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial ByteBuffer int diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.nio.ByteBuffer;', owner='class C', parameters='int unknown', members='', java=None, root=None):
    prefix = imports + '\n' + owner + ' { ' + members + ' void m(' + parameters + ') throws Exception {\n'
    source = prefix + 'Object result = ' + expression + ';\n} }\n'
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1), java, root)
    line = prefix.count('\n') + 1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified
        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(line, 'result') is None
        return index, None
    rhs = index.rhs_at(line, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)




def _expr(elements):
    return 'ByteBuffer.wrap(new byte[]{'+elements+'}).getInt()'


@pytest.mark.parametrize('elements,expected', [
    ('1,2,3,4',16909060), ('-128,0,0,0',-2147483648),
    ('-1,-1,-1,-1',-1), ('127,-1,-1,-1',2147483647),
    ('0,0,0,0',0), ('0,0,0,1',1), ('0,0,1,0',256),
    ('0,-128,0,0',8388608), ('-1,0,0,0',-16777216),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_big_endian_signed_int(elements,expected,allow):
    actual = _fold(_expr(elements),allow=allow)
    assert type(actual) is int and actual == expected


def test_original_primitive_conditions_and_width_refusal():
    expression = _expr('1,2,3,4')
    assert _fold(expression+' == 16909060') is True
    assert _fold(expression+' > 0') is True
    assert _fold('('+expression+' == 16909060) ? 7 : 9') == 7
    assert _fold('"bits=" + '+expression) is folder.REFUSE


@pytest.mark.parametrize('elements', [
    '', '0', '0,0,0', '0,0,0,0,0', '128,0,0,0', '-129,0,0,0',
    '+1,0,0,0','-0,0,0,0','01,0,0,0','0x1,0,0,0','1L,0,0,0',
    '1_0,0,0,0',"'a',0,0,0",'true,0,0,0','unknown,0,0,0',
    '(1),0,0,0','1+0,0,0,0','~1,0,0,0',
])
def test_outside_direct_canonical_signed_byte_subset_unknown(elements):
    assert _fold(_expr(elements)) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'ByteBuffer.wrap(unknown).getInt()',
    'ByteBuffer.wrap(new int[]{1,2,3,4}).getInt()',
    'ByteBuffer.wrap(new byte[4]).getInt()',
    'ByteBuffer.wrap(new byte[][]{{1,2,3,4}}).getInt()',
    'ByteBuffer.wrap(new byte[]{1,2,3,4},0,4).getInt()',
    'ByteBuffer.wrap(new byte[]{1,2,3,4}).getInt(0)',
    'ByteBuffer.wrap(new byte[]{1,2,3,4}).getLong()',
    'ByteBuffer.wrap(new byte[]{1,2,3,4})',
    'ByteBuffer.wrap(new byte[]{1,2,3,4}).order(unknown).getInt()',
    'java.nio.ByteBuffer.wrap(new byte[]{1,2,3,4}).getInt()',
])
def test_no_object_alias_offset_order_dimensions_or_other_terminal_authority(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import project.ByteBuffer;'},
    {'parameters':'Object ByteBuffer'}, {'owner':'class C extends Object'}, {'owner':'class C<T>'},
    {'imports':'import java.nio.ByteBuffer; import static project.Names.*;'},
    {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_actual_namespace_and_complete_source_proof(context):
    assert _fold(_expr('1,2,3,4'),**context) is folder.REFUSE


def test_comments_caps_callbacks_and_existing_adapters():
    assert _fold('ByteBuffer.wrap(new byte[]{1,/* second */2,3,4}).getInt(/* no arguments */)') == 16909060
    assert _fold(_expr('1,2,3,4'),members=' '*65537) is folder.REFUSE
    index,rhs = _index(_expr('1,2,3,4'))
    assert folder.fold_expr(rhs,lambda _name,_depth:16909060) is folder.REFUSE
    assert _fold('Double.compare(-0.0,0.0)',imports='import java.lang.Double;') == -1
    assert _fold('new String(new byte[]{65,66},"US-ASCII")',imports='import java.lang.String;') == 'AB'
    assert _fold('Integer.bitCount(3)',imports='import java.lang.Integer;') == 2
    assert _fold('"old".toString()') == 'old'


def test_custom_owned_bytebuffer_keeps_old_summary_and_unknown_instance_chain(tmp_path):
    project = tmp_path/'project'
    project.mkdir()
    (project/'ByteBuffer.java').write_text('package project; public class ByteBuffer { public static ByteBuffer wrap(byte[] ignored) { return new ByteBuffer(); } public static int getInt() { return 7; } }\n')
    app = tmp_path/'app'
    app.mkdir()
    caller = app/'C.java'
    imports = 'package app;\nimport project.ByteBuffer;'
    expression = 'ByteBuffer.getInt()'
    source = imports+'\nclass C {  void m(int unknown) throws Exception {\nObject result = '+expression+';\n} }\n'
    caller.write_text(source)
    assert _fold(expression,imports=imports,java=str(caller),root=str(tmp_path)) == 7
    # No existing source-instance factory binder proves this custom chain.
    chain = _expr('1,2,3,4')
    caller.write_text(source.replace(expression,chain))
    assert _fold(chain,imports=imports,java=str(caller),root=str(tmp_path)) is folder.REFUSE
