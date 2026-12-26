"""C macro formal placeholders are not global scalar macro dependencies."""
from collections import OrderedDict
from pathlib import Path
import pytest
from core.inventory import macro_resolve as macros


@pytest.fixture(autouse=True)
def _original_module_and_private_cache(monkeypatch):
    root=Path(__file__).resolve().parents[3]
    assert Path(macros.__file__).resolve()==root/'core/inventory/macro_resolve.py'
    monkeypatch.setattr(macros,'_table_cache',OrderedDict())


def _owned(tmp_path,header):
    path=tmp_path/'defs.h'
    path.write_text(header,encoding='utf-8')
    table=macros._build_macro_table(tmp_path)
    assert path.read_bytes()==header.encode('utf-8')
    return table


def test_original_owned_table_and_resolver_do_not_borrow_global_scalar_for_formal(tmp_path):
    table=_owned(tmp_path,'#define LIMIT 7\n#define PICK(LIMIT) (LIMIT)\n')
    assert table=={'LIMIT':('','7'),'PICK':('(LIMIT)','(LIMIT)')}
    result=macros.resolve_macros(tmp_path,'int result = PICK(3);',table=table)
    assert result==[('PICK(LIMIT)','(LIMIT)')]
    # Definition/body display is raw and unchanged; this API does not return 3.
    assert macros.resolve_macros(tmp_path,'int result = PICK(3);')==result
    assert macros._build_macro_table(tmp_path) is table


def test_direct_source_root_still_resolves_even_if_same_name_is_a_formal(tmp_path):
    table=_owned(tmp_path,'#define LIMIT 7\n#define PICK(LIMIT) (LIMIT)\n')
    assert macros.resolve_macros(tmp_path,'int result=LIMIT + PICK(3);',table=table)==[
        ('LIMIT','7'),('PICK(LIMIT)','(LIMIT)')]


def test_unbound_body_names_remain_transitive_and_ordered_leaf_first(tmp_path):
    table=_owned(tmp_path,'#define LIMIT 7\n#define VALUE 11\n#define PICK(LIMIT) ((LIMIT)+VALUE)\n')
    assert macros.resolve_macros(tmp_path,'PICK(3)',table=table)==[
        ('VALUE','11'),('PICK(LIMIT)','((LIMIT)+VALUE)')]


def test_binding_is_per_definition_not_global_name_suppression(tmp_path):
    table=_owned(tmp_path,'#define BASE 7\n#define INNER(x) ((x)+BASE)\n#define OUTER(BASE) INNER(BASE)\n')
    assert macros.resolve_macros(tmp_path,'OUTER(3)',table=table)==[
        ('BASE','7'),('INNER(x)','((x)+BASE)'),('OUTER(BASE)','INNER(BASE)')]


@pytest.mark.parametrize('params',['(LIMIT, OTHER)','( LIMIT ,\tOTHER )'])
def test_multiple_simple_formals_never_import_unrelated_constants(params,tmp_path):
    table=_owned(tmp_path,'#define LIMIT 7\n#define OTHER 9\n#define PICK'+params+' ((LIMIT)+(OTHER))\n')
    assert macros.resolve_macros(tmp_path,'PICK(3,4)',table=table)==[
        ('PICK'+params,'((LIMIT)+(OTHER))')]


@pytest.mark.parametrize('params',['','()'])
def test_object_like_and_empty_formal_lists_keep_actual_scalar_dependency(params,tmp_path):
    table={'LIMIT':('','7'),'PICK':(params,'LIMIT')}
    assert macros.resolve_macros(tmp_path,'PICK',table=table)==[('LIMIT','7'),('PICK'+params,'LIMIT')]


@pytest.mark.parametrize('params',['(LIMIT,...)','(LIMIT, LIMIT)','(LIMIT=1)',
    '(LIMIT','LIMIT)','(LÍMIT)','('+','.join('P'+str(i) for i in range(33))+')',
    '('+' '*4097+'LIMIT)'])
def test_unproved_parameter_syntax_and_caps_keep_original_lexical_view(params,tmp_path):
    table={'LIMIT':('','7'),'PICK':(params,'LIMIT')}
    assert macros.resolve_macros(tmp_path,'PICK(3)',table=table)==[
        ('LIMIT','7'),('PICK'+params,'LIMIT')]


@pytest.mark.parametrize('depth',[0,1,2,3])
def test_original_depth_and_unchanged_root_display_controls(depth,tmp_path):
    table=_owned(tmp_path,'#define LIMIT 7\n#define ROOT(x) (x)+MID\n#define MID LEAF\n#define LEAF 11\n')
    expected=[('ROOT(x)','(x)+MID')]
    if depth>=1:expected.insert(0,('MID','LEAF'))
    if depth>=2:expected.insert(0,('LEAF','11'))
    assert macros.resolve_macros(tmp_path,'ROOT(3)',max_depth=depth,table=table)==expected
    assert macros.resolve_macros(tmp_path,'ordinary(3)',table=table)==[]
    assert macros.resolve_macros(tmp_path,'',table=table)==[]
