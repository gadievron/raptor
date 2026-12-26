"""Closed indexed Integer field values, not a general JDK field resolver."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.lang.Integer;', parameters='String unknown', members='', owner='class C'):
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



@pytest.mark.parametrize('expression,expected', [
    ('Integer.MIN_VALUE', -2147483648), ('Integer.MAX_VALUE', 2147483647),
    ('Integer.SIZE', 32), ('Integer.BYTES', 4),
    ('Integer./* field trivia */BYTES', 4),
    ('Integer.MAX_VALUE - Integer.MIN_VALUE', None),
    ('"012345".substring(Integer.BYTES)', '45'),
    ('"abcd".length() == Integer.BYTES', None),
    ('Integer.SIZE / Integer.BYTES', 8),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_field_values_and_string_consumers(expression, expected, allow):
    result = _fold(expression, allow=allow)
    if expected is None:
        assert result is folder.REFUSE
    else:
        assert type(result) is type(expected) and result == expected, ascii(result)


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.Integer;'},
    {'imports':'import java.lang.*;'},
    {'imports':'import java.lang.Integer; import static other.Holder.*;'},
    {'imports':'import java.lang.Integer; import static other.Holder.Integer;'},
    {'parameters':'Object Integer'}, {'members':'Object Integer;'},
    {'members':'class Integer {}'}, {'owner':'class C extends Base'},
    {'owner':'class C<T>'}, {'members':'// raw \\u0061\n'},
    {'members':'// é\n'},
])
@pytest.mark.parametrize('field', ['MIN_VALUE','MAX_VALUE','SIZE','BYTES'])
def test_unproved_standard_target_never_borrows_integer_fields(context, field):
    assert _fold('Integer.'+field, **context) is folder.REFUSE


@pytest.mark.parametrize('expression', ['Integer.TYPE','Integer.UNKNOWN',
    'java.lang.Integer.BYTES', 'Long.BYTES', 'unknown.BYTES'])
def test_unadmitted_fields_and_receiver_forms_refuse(expression):
    assert _fold(expression) is folder.REFUSE


def test_raw_fold_callbacks_and_flow_pattern_cannot_supply_target_authority():
    index, rhs = _index('Integer.BYTES')
    assert folder.fold_expr(rhs, lambda _name, _depth: 4) is folder.REFUSE
    source = ('import java.lang.Integer;\nclass C { void m(Object x) {\n'
              'if (!(x instanceof Handler Integer)) return;\n'
              'Object result = Integer.BYTES;\n} }\n')
    index = folder.JavaConstIndex(source, (1,source.count('\n')+1))
    assert index.ok
    rhs = index.rhs_at(4,'result')
    assert rhs is not None and rhs.text == b'Integer.BYTES'
    assert folder.fold_expr_at(None,rhs,rhs,index) is folder.REFUSE


def test_old_integer_calls_and_other_static_type_guards_stay():
    assert _fold('Integer.bitCount(-1)') == 32
    assert _fold('Integer.bitCount(-1)', imports='import other.Integer;') is folder.REFUSE
    assert _fold('Boolean.parseBoolean("true")', imports='import java.lang.Boolean;') is True
    assert _fold('Boolean.parseBoolean("true")', imports='import other.Boolean;') is folder.REFUSE
    assert _fold('Math.min(3,5)', imports='import java.lang.Math;') == 3


@pytest.mark.parametrize('expression,expected', [
    ('Integer.BYTES == 4','value = "yes";'),
    ('Integer.MAX_VALUE < 0','value = "no";'),
    ('Integer.MIN_VALUE < 0','value = "yes";'),
])
def test_original_cfg_and_reaching_definitions_observe_field_constants(expression, expected):
    source = ('import java.lang.Integer;\nclass C { void m(java.io.PrintWriter out) {\n'
              'String value;\nif ('+expression+') { value = "yes"; } '
              'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source,'m')
    assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(value);')
    assert {definition.label for definition in reaching_defs(cfg).at(sink,'value')} == {expected}


@pytest.mark.parametrize('allow', [False, True])
def test_known_field_value_does_not_invent_integer_method_operand_width(allow):
    # The field dispatch proves an exact value. The pre-existing method
    # overload gate separately requires literal/operator int-width syntax;
    # field_access is deliberately outside that gate's admitted shapes.
    value = _fold('Integer.SIZE', allow=allow)
    assert type(value) is int and value == 32
    assert _fold('Integer.bitCount(Integer.SIZE)', allow=allow) is folder.REFUSE
    neighbor = _fold('Integer.bitCount(32)', allow=allow)
    assert type(neighbor) is int and neighbor == 1


@pytest.mark.parametrize('field', ['MIN_VALUE','MAX_VALUE','SIZE','BYTES'])
@pytest.mark.parametrize('allow', [False, True])
def test_explicit_custom_integer_source_keeps_original_xfile_value(tmp_path,field,allow):
    project=tmp_path/'project'
    project.mkdir()
    declaration=project/'Integer.java'
    declaration.write_text('package project; public class Integer { public static final int '+field+' = 7; }',encoding='utf-8')
    source=('import project.Integer;\nclass C { void m() {\nObject result = Integer.'+field+';\n} }\n')
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result')
    assert rhs is not None and rhs.text==('Integer.'+field).encode('ascii')
    result=folder.fold_expr_at(None,rhs,rhs,index,allow_taint_free=allow)
    assert type(result) is int and result==7
    assert caller.read_text(encoding='utf-8')==source


@pytest.mark.parametrize('variant',['missing','value-shadow','standard-uncertain','static-wildcard'])
def test_custom_source_fallback_does_not_invent_uncertain_standard_constants(tmp_path,variant):
    project=tmp_path/'project';project.mkdir()
    (project/'Integer.java').write_text('package project; public class Integer { public static final int SIZE=7; }',encoding='utf-8')
    imports='import project.Integer;'
    parameters=''
    if variant=='missing':
        imports='import missing.Integer;'
    elif variant=='value-shadow':
        parameters='Object Integer'
    elif variant=='standard-uncertain':
        imports='import java.lang.Integer;'
        parameters='Object Integer'
    else:
        imports='import java.lang.Integer; import static project.Holder.*;'
    source=imports+'\nclass C { void m('+parameters+') {\nObject result=Integer.SIZE;\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    assert folder.fold_expr_at(None,rhs,rhs,index) is folder.REFUSE


@pytest.mark.parametrize('package', ['project',''])
@pytest.mark.parametrize('field', ['MIN_VALUE','MAX_VALUE','SIZE','BYTES'])
@pytest.mark.parametrize('allow', [False,True])
def test_original_same_and_default_package_integer_fields_retain_source_values(tmp_path,package,field,allow):
    directory=tmp_path/package if package else tmp_path
    directory.mkdir(exist_ok=True)
    prefix='package '+package+';\n' if package else ''
    (directory/'Integer.java').write_text(prefix+'public class Integer { public static final int '+field+'=7; }',encoding='utf-8')
    # Keep physical result row3 in both variants, without an explicit import.
    source=prefix+('' if package else '\n')+'class C { void m() {\nObject result=Integer.'+field+';\n} }\n'
    caller=directory/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    assert rhs.text==('Integer.'+field).encode('ascii')
    original=index.xfile.resolve_field('Integer',field,allow)
    assert type(original) is int and original==7
    result=folder.fold_expr_at(None,rhs,rhs,index,allow_taint_free=allow)
    assert type(result) is int and result==7
    assert caller.read_text(encoding='utf-8')==source
