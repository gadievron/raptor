"""Closed indexed Objects int32 checked ranges; exceptions stay unknown."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.util.Objects;', parameters='String unknown', members='', owner='class C'):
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
    ('Objects.checkIndex(0,1)',0), ('Objects.checkIndex(3,4)',3),
    ('Objects.checkIndex(2147483646,2147483647)',2147483646),
    ('Objects.checkFromToIndex(0,0,0)',0), ('Objects.checkFromToIndex(4,4,4)',4),
    ('Objects.checkFromToIndex(1,3,4)',1),
    ('Objects.checkFromToIndex(2147483647,2147483647,2147483647)',2147483647),
    ('Objects.checkFromIndexSize(0,0,0)',0), ('Objects.checkFromIndexSize(4,0,4)',4),
    ('Objects.checkFromIndexSize(1,3,4)',1),
    ('Objects.checkFromIndexSize(2147483647,0,2147483647)',2147483647),
    ('Objects.checkFromIndexSize(0,2147483647,2147483647)',0),
    ('Objects.checkIndex(/* index */ 1+1, /* length */ 4)',2),
    ('"abcd".substring(Objects.checkIndex(2,4))','cd'),
    ('"abcd".substring(Objects.checkFromToIndex(4,4,4))',''),
    ('Objects.checkIndex(1,2)==1',True),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_valid_ranges_and_value_consumers(expression,expected,allow):
    result=_fold(expression,allow=allow)
    assert type(result) is type(expected) and result==expected,ascii(result)


@pytest.mark.parametrize('expression', [
    'Objects.checkIndex(0,0)', 'Objects.checkIndex(-1,4)', 'Objects.checkIndex(4,4)',
    'Objects.checkIndex(0,-1)', 'Objects.checkFromToIndex(-1,1,2)',
    'Objects.checkFromToIndex(2,1,2)', 'Objects.checkFromToIndex(0,3,2)',
    'Objects.checkFromToIndex(0,0,-1)', 'Objects.checkFromIndexSize(-1,0,2)',
    'Objects.checkFromIndexSize(0,-1,2)', 'Objects.checkFromIndexSize(0,0,-1)',
    'Objects.checkFromIndexSize(2147483647,1,2147483647)',
    'Objects.checkFromIndexSize(2147483647,2147483647,2147483647)',
    'Objects.checkIndex(2147483647+1,2147483647)',
    'Objects.checkIndex(unknown,4)', 'Objects.checkIndex(1L,4)',
    "Objects.checkIndex('a',100)", 'Objects.checkIndex(true,4)',
    'Objects.checkIndex(null,4)', 'Objects.checkIndex(new Integer(1),4)',
    'Objects.checkIndex(Integer.SIZE,100)', 'Objects.checkIndex(1.0,4)',
    'Objects.checkIndex()', 'Objects.checkIndex(1)', 'Objects.checkIndex(1,2,3)',
    'Objects.checkFromToIndex(0,1)', 'Objects.checkFromIndexSize(0,1,2,3)',
    'java.util.Objects.checkIndex(1,2)',
])
@pytest.mark.parametrize('allow',[False,True])
def test_exceptional_unproved_width_value_arity_and_receiver_ranges_refuse(expression,allow):
    assert _fold(expression,allow=allow) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.Objects;'}, {'imports':'import java.util.*;'},
    {'imports':'import java.util.Objects; import static other.Holder.*;'},
    {'imports':'import java.util.Objects; import static other.Holder.Objects;'},
    {'parameters':'Object Objects'}, {'members':'Object Objects;'},
    {'members':'class Objects {}'}, {'owner':'class C extends Base'},
    {'owner':'class C<T>'}, {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_standard_objects_binding_needs_original_source_guard(context):
    assert _fold('Objects.checkIndex(1,2)',**context) is folder.REFUSE


def test_raw_callbacks_and_legacy_require_nonnull_keep_original_contract():
    _native,rhs=_index('Objects.checkIndex(1,2)')
    assert folder.fold_expr(rhs,lambda _name,_depth:1) is folder.REFUSE
    assert _fold('Objects.requireNonNull("known")')=='known'
    assert _fold('Objects.requireNonNull(null)') is folder.REFUSE
    assert _fold('Math.toIntExact(1L)',imports='import java.lang.Math;')==1
    assert _fold("Character.toUpperCase('a')",imports='import java.lang.Character;')==folder._JavaChar('A')


@pytest.mark.parametrize('expression,expected',[
    ('Objects.checkIndex(1,2)==1','value = "yes";'),
    ('Objects.checkFromIndexSize(4,0,4)<0','value = "no";'),
])
def test_original_cfg_and_rd_consume_known_checked_index(expression,expected):
    source=('import java.util.Objects;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value = "yes"; } '
        'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={expected}


def test_real_custom_objects_source_keeps_old_xfile_summary_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'Objects.java').write_text('package project; public class Objects { public static int checkIndex(int i,int length){return 7;} }',encoding='utf-8')
    source='import project.Objects;\nclass C { void m() {\nObject result=Objects.checkIndex(1,2);\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None and rhs.text==b'Objects.checkIndex(1,2)'
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is int and result==7


@pytest.mark.parametrize('expression',[
    'Objects.checkIndex(unknown,4)', 'Objects.checkIndex(1,unknown)',
    'Objects.checkFromToIndex(unknown,2,4)',
    'Objects.checkFromToIndex(1,unknown,4)',
    'Objects.checkFromToIndex(1,2,unknown)',
    'Objects.checkFromIndexSize(unknown,2,4)',
    'Objects.checkFromIndexSize(1,unknown,4)',
    'Objects.checkFromIndexSize(1,2,unknown)',
])
@pytest.mark.parametrize('allow',[False,True])
def test_valid_java_unknown_int_at_every_range_position_remains_unproved(expression,allow):
    assert _fold(expression,parameters='int unknown',allow=allow) is folder.REFUSE
