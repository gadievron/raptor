"""A sole declared method is not a complete inherited overload set."""
from pathlib import Path
import pytest
from core.analysis import java_xfile_const as xfile
from core.analysis import const_fold_java as folder


def test_original_module_origins():
    root=Path(__file__).resolve().parents[3]
    assert Path(xfile.__file__).resolve()==root/'core/analysis/java_xfile_const.py'
    assert Path(folder.__file__).resolve()==root/'core/analysis/const_fold_java.py'


def _owned(tmp_path,*,hierarchy=True,expression='Util.fixed(1)',extra_method=''):
    package=tmp_path/'p';package.mkdir()
    base='package p; public class Base { public static final int LIMIT=7; public static String fixed(int n){return "base";} }'
    util='package p; public class Util'+(' extends Base' if hierarchy else '')+' { public static String fixed(String n){return "local";} '+extra_method+' }'
    (package/'Base.java').write_text(base,encoding='utf-8')
    (package/'Util.java').write_text(util,encoding='utf-8')
    source='import p.Util;\nclass C { void m() {\nObject result='+expression+';\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    resolver=xfile.make_xfile_resolver(str(caller),str(tmp_path));assert resolver is not None and resolver.ok
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None and rhs.text==expression.encode('ascii')
    return resolver,index,rhs,caller,source


@pytest.mark.parametrize('allow',[False,True])
def test_inherited_same_arity_overload_cannot_borrow_wrong_local_return(tmp_path,allow):
    # Valid Java: int argument selects inherited Base.fixed(int), whose
    # literal is "base", not local Util.fixed(String)'s "local".
    resolver,index,rhs,caller,source=_owned(tmp_path)
    assert resolver.resolve_method('Util','fixed',1,allow) is folder.REFUSE
    assert folder.fold_expr_at(None,rhs,rhs,index,allow_taint_free=allow) is folder.REFUSE
    assert resolver.resolve_method('Util','fixed',1,allow) is folder.REFUSE
    assert caller.read_text(encoding='utf-8')==source


@pytest.mark.parametrize('allow',[False,True])
def test_no_hierarchy_same_class_summary_remains_exact(tmp_path,allow):
    resolver,index,rhs,_caller,_source=_owned(tmp_path,hierarchy=False,expression='Util.fixed("argument")')
    direct=resolver.resolve_method('Util','fixed',1,allow)
    result=folder.fold_expr_at(None,rhs,rhs,index,allow_taint_free=allow)
    assert type(direct) is str and direct=='local'
    assert type(result) is str and result=='local'


def test_existing_inherited_field_protocol_is_untouched(tmp_path):
    resolver,index,rhs,_caller,_source=_owned(tmp_path,expression='Util.LIMIT')
    direct=resolver.resolve_field('Util','LIMIT',False)
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(direct) is int and direct==7
    assert type(result) is int and result==7


@pytest.mark.parametrize('extra',[
    'public static String fixed(int n){return "other";}',
    'public static String fixed(){return "other";}',
])
def test_existing_declared_overload_refusal_stays_fail_closed(tmp_path,extra):
    resolver,index,rhs,_caller,_source=_owned(tmp_path,hierarchy=False,expression='Util.fixed("argument")',extra_method=extra)
    assert resolver.resolve_method('Util','fixed',1,False) is folder.REFUSE
    assert folder.fold_expr_at(None,rhs,rhs,index) is folder.REFUSE


def test_original_indexed_predicate_cannot_use_wrong_declared_method_literal(tmp_path):
    resolver,index,rhs,_caller,_source=_owned(tmp_path,expression='Util.fixed(1).equals("local")')
    # The original index/XFile contract supports this predicate directly.
    # Java's inherited fixed(int) returns "base", so old local-derived True
    # is false exactness; conservative corrected summary must stay unknown.
    assert resolver.resolve_method('Util','fixed',1,False) is folder.REFUSE
    assert folder.fold_expr_at(None,rhs,rhs,index) is folder.REFUSE


def test_real_custom_objects_no_hierarchy_keeps_old_literal_summary(tmp_path):
    package=tmp_path/'project';package.mkdir()
    (package/'Objects.java').write_text('package project; public class Objects { public static int checkIndex(int i,int length){return 7;} }',encoding='utf-8')
    caller=tmp_path/'C.java';source='import project.Objects;\nclass C { void m(){\nObject result=Objects.checkIndex(1,2);\n} }\n';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path));assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is int and result==7


@pytest.mark.parametrize('base_member', ['', 'public static String other(int n){return "other";}',
    'public static String fixed(){return "base-zero";}'])
def test_known_source_base_disjoint_name_or_arity_preserves_own_positive(tmp_path,base_member):
    resolver,index,rhs,_caller,_source=_owned(tmp_path,expression='Util.fixed("argument")')
    base=tmp_path/'p'/'Base.java'
    base.write_text('package p; public class Base { '+base_member+' }',encoding='utf-8')
    # Fresh authentic resolver/index, before any lookup/cache of the changed fixture.
    source=_source;caller=_caller
    resolver=xfile.make_xfile_resolver(str(caller),str(tmp_path));assert resolver is not None and resolver.ok
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path));assert index.ok
    rhs=index.rhs_at(3,'result');assert rhs is not None
    assert resolver.resolve_method('Util','fixed',1,False)=='local'
    assert folder.fold_expr_at(None,rhs,rhs,index)=='local'
    assert resolver.resolve_method('Util','fixed',0,False) is folder.REFUSE
    assert resolver.resolve_method('Util','fixed',1,False)=='local'


@pytest.mark.parametrize('uncertainty',['missing','cycle','malformed','ambiguous','interface'])
def test_unproved_hierarchy_never_counts_as_absent_competing_method(tmp_path,uncertainty):
    _resolver,_index,_rhs,caller,source=_owned(tmp_path,expression='Util.fixed("argument")')
    base=tmp_path/'p'/'Base.java'
    if uncertainty=='missing':
        base.unlink()
    elif uncertainty=='cycle':
        base.write_text('package p; public class Base extends Util {}',encoding='utf-8')
    elif uncertainty=='malformed':
        base.write_text('package p; public class Base { void incomplete( {} }',encoding='utf-8')
    elif uncertainty=='ambiguous':
        duplicate=tmp_path/'duplicate';duplicate.mkdir()
        (duplicate/'Base.java').write_text('package p; public class Base {}',encoding='utf-8')
    else:
        (tmp_path/'p'/'Util.java').write_text('package p; public class Util implements Unknown { public static String fixed(String n){return "local";} }',encoding='utf-8')
    resolver=xfile.make_xfile_resolver(str(caller),str(tmp_path));assert resolver is not None and resolver.ok
    assert resolver.resolve_method('Util','fixed',1,False) is folder.REFUSE
