"""One signed/unsigned int32 explicit-radix String representation domain."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.lang.Integer;', parameters='int unknown', members='', owner='class C'):
    source = (imports + '\n' + owner + ' { ' + members + ' void m(' + parameters
              + ') {\nObject result = ' + expression + ';\n} }\n')
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(3, 'result') is None
        return index, None
    assert index.ok, 'original retained Java grammar required'
    rhs = index.rhs_at(3, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == 2
    return index, rhs


def _fold(expression, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index)


@pytest.mark.parametrize('expression,expected', [
    ('Integer.toString(-31,16)', '-1f'),
    ('Integer.toUnsignedString(-31,16)', 'ffffffe1'),
    ('Integer.toString(0,2)', '0'),
    ('Integer.toUnsignedString(0,36)', '0'),
    ('Integer.toString(10,2)', '1010'),
    ('Integer.toString(-10,2)', '-1010'),
    ('Integer.toString(35,36)', 'z'),
    ('Integer.toString(36,36)', '10'),
    ('Integer.toString(35,35)', '10'),
    ('Integer.toString(2147483647,16)', '7fffffff'),
    ('Integer.toString(-2147483648,16)', '-80000000'),
    ('Integer.toUnsignedString(-2147483648,16)', '80000000'),
    ('Integer.toUnsignedString(-1,16)', 'ffffffff'),
    ('Integer.toUnsignedString(-1,10)', '4294967295'),
    ('Integer.toUnsignedString(-1,2)', '11111111111111111111111111111111'),
    ('Integer.toString(/* data */ 31, /* radix */ 16)', '1f'),
    ('Integer.toString(-31,16).length()', 3),
    ('Integer.toString(-31,16).equals("-1f")', True),
    ('Integer.toUnsignedString(-1,16).substring(4)', 'ffff'),
])
def test_original_indexed_api_strict_radix_boundaries_and_string_consumers(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected, ascii(result)


@pytest.mark.parametrize('expression', [
    'Integer.toString(1)', 'Integer.toUnsignedString(1)',
    'Integer.toString(1,1)', 'Integer.toString(1,37)',
    'Integer.toUnsignedString(1,0)',
    'Integer.toString(1,16,2)', 'Integer.toString()',
    'Integer.toString(1L,16)', 'Integer.toUnsignedString(1,16L)',
    "Integer.toString('a',16)", 'Integer.toString(true,16)',
    'Integer.toString(null,16)', 'Integer.toString(unknown,16)',
    'Integer.toString(1,unknown)', 'Integer.toString(1.0,16)',
    'Integer.toString(new Integer(1),16)',
    'java.lang.Integer.toString(31,16)',
])
def test_unmodelled_width_radix_arity_binding_and_unknown_refuse(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''},
    {'imports':'import other.Integer;'},
    {'imports':'import java.lang.Integer; import static other.Holder.*;'},
    {'imports':'import java.lang.Integer; import static other.Holder.Integer;'},
    {'parameters':'Object Integer'},
    {'members':'Object Integer;'},
    {'owner':'class C extends Base'},
    {'members':'class Integer {}'},
])
def test_closed_original_jdk_binding_protocol_refuses_unproved_context(context):
    assert _fold('Integer.toString(31,16)', **context) is folder.REFUSE


def test_raw_callbacks_and_source_unicode_do_not_authorize_representation():
    index, rhs = _index('Integer.toString(31,16)')
    assert folder.fold_expr(rhs, lambda _name, _depth: 31) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE,
                            allow_taint_free=True) is folder.REFUSE
    index, rhs = _index('Integer.toString(31,16)', imports='import java.lang.Integer; // \\u0061')
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE
    index, rhs = _index('Integer.toString(31,16)', imports='import java.lang.Integer; // é')
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE
    index, rhs = _index('Integer.toString(31,16)', imports='import java.lang.Integer; /*' + 'x'*65536 + '*/')
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


def test_existing_plain_string_identity_decimal_and_primitive_domains_remain():
    assert _fold('"known".toString()') == 'known'
    assert _fold('String.valueOf(-31)') == '-31'
    assert _fold('"known".toString() == "known"') is folder.REFUSE
    assert _fold('Integer.parseInt("1f",16)') == 31
    assert _fold('Integer.reverse(1)') == -2147483648
    assert _fold('Integer.bitCount(-1)') == 32
    assert _fold('Integer.divideUnsigned(-1,1)') == -1


@pytest.mark.parametrize('expression,expected', [
    ('Integer.toString(-31,16).equals("-1f")', 'value = "yes";'),
    ('Integer.toUnsignedString(-1,16).length() == 99', 'value = "no";'),
])
def test_original_cfg_rd_observes_known_representation(expression, expected):
    source = ('import java.lang.Integer;\nclass C { void m(java.io.PrintWriter out) {\n'
              'String value;\nif (' + expression + ') { value = "yes"; } '
              'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, 'm')
    assert cfg is not None, 'original Java CFG required'
    assert 'if:constant-resolved' in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(value);')
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, 'value')}
    assert definitions == {expected}


def test_original_cfg_unknown_int_keeps_both_reaching_definitions():
    source = ('import java.lang.Integer;\nclass C { void m(java.io.PrintWriter out, int unknown) {\n'
              'String value;\nif (Integer.toString(unknown,16).equals("1f")) '
              '{ value = "yes"; } else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, 'm')
    assert cfg is not None, 'original Java CFG required'
    assert 'if:constant-resolved' not in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(value);')
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, 'value')}
    assert definitions == {'value = "yes";', 'value = "no";'}
