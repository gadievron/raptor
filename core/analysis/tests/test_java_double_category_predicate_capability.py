"""Closed indexed Double category predicates, without scalar floating values."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.lang.Double;', parameters='String unknown', members='', owner='class C'):
    source = (imports + '\n' + owner + ' { ' + members + ' void m(' + parameters
              + ') {\nObject result = ' + expression + ';\n} }\n')
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    # Preserve the exact fixture bytes; members may contain physical LF rows.
    prefix = imports + '\n' + owner + ' { ' + members + ' void m(' + parameters + ') {\n'
    result_line = prefix.count('\n') + 1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(result_line, 'result') is None
        return index, None
    assert index.ok, 'original retained Java grammar required'
    rhs = index.rhs_at(result_line, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == result_line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)




@pytest.mark.parametrize('argument,expected_category', [
    ('Double.NaN','nan'), ('Double.POSITIVE_INFINITY','infinite'),
    ('Double.NEGATIVE_INFINITY','infinite'), ('0.0','finite'),
    ('-0.0','finite'), ('+1.25','finite'), ('999999.999999','finite'),
    ('0.000001','finite'), ('Double./* field */NaN','nan'),
])
@pytest.mark.parametrize('method,category', [('isNaN','nan'), ('isInfinite','infinite'), ('isFinite','finite')])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_category_queries(argument, expected_category, method, category, allow):
    # Independent literal category oracle: no host float or implementation helper.
    result = _fold('Double.'+method+'('+argument+')',allow=allow)
    assert type(result) is bool and result is (expected_category == category)


@pytest.mark.parametrize('argument', ['1', '1L', '1.0F','1.0D','1e3','0x1.0p0',
    '1_0.0', '1000000.0', '0.0000001', '.5', '1.', 'unknown', 'null', 'true',
    "'a'", 'new Double(1.0)', '1.0+2.0', '(1.0)', 'Double.MAX_VALUE',
    'java.lang.Double.NaN', 'Float.NaN', 'other.NaN'])
def test_unproved_floating_domains_refuse(argument):
    assert _fold('Double.isFinite('+argument+')') is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.Double;'}, {'imports':'import java.lang.*;'},
    {'imports':'import java.lang.Double; import static other.Holder.*;'},
    {'imports':'import java.lang.Double; import static other.Holder.Double;'},
    {'parameters':'Object Double'}, {'members':'Object Double;'},
    {'members':'class Double {}'}, {'owner':'class C extends Base'},
    {'owner':'class C<T>'}, {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_category_target_needs_unchanged_closed_indexed_source_proof(context):
    assert _fold('Double.isNaN(Double.NaN)',**context) is folder.REFUSE
    assert _fold('Double.isFinite(1.0)',**context) is folder.REFUSE


@pytest.mark.parametrize('expression', ['Double.NaN','Double.POSITIVE_INFINITY',
    'Double.NEGATIVE_INFINITY','1.0','-0.0', 'Double.isNaN()',
    'Double.isNaN(Double.NaN, Double.NaN)', 'Double.isNaN(Double.NaN)==1'])
def test_no_standalone_float_schema_or_wrong_arity_upgrade(expression):
    assert _fold(expression) is folder.REFUSE


def test_raw_fold_callbacks_cannot_supply_static_double_target():
    _native,rhs = _index('Double.isFinite(1.0)')
    assert folder.fold_expr(rhs,lambda _name,_depth:1) is folder.REFUSE
    assert _fold('Integer.bitCount(-1)',imports='import java.lang.Integer;') == 32
    assert _fold('Integer.SIZE',imports='import java.lang.Integer;') == 32
    assert _fold('Boolean.parseBoolean("true")',imports='import java.lang.Boolean;') is True


@pytest.mark.parametrize('expression,expected', [
    ('Double.isNaN(Double.NaN)','value = "yes";'),
    ('Double.isFinite(Double.POSITIVE_INFINITY)','value = "no";'),
    ('Double.isInfinite(-0.0)','value = "no";'),
])
def test_original_cfg_and_reaching_definitions_observe_only_bool_categories(expression,expected):
    source=('import java.lang.Double;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value = "yes"; } '
        'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m')
    assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(node for node in cfg.nodes() if node.label=='out.println(value);')
    assert {definition.label for definition in reaching_defs(cfg).at(sink,'value')} == {expected}
