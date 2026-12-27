"""Pure-literal index facts require verified Java pre-lexical source mapping."""
from pathlib import Path
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg


def test_original_module_origins():
    root=Path(__file__).resolve().parents[3]
    assert Path(folder.__file__).resolve()==root/'core/analysis/const_fold_java.py'


def _raw_rhs(source):
    parser=folder._parser()
    assert parser is not None, 'original retained grammar required'
    tree=parser.parse(source.encode('utf-8'))
    assert not tree.root_node.has_error, 'witness requires genuine raw error-free CST'
    pending=[tree.root_node]
    while pending:
        node=pending.pop()
        if node.type=='variable_declarator':
            name=node.child_by_field_name('name')
            if name is not None and name.text==b'result':
                rhs=node.child_by_field_name('value')
                assert rhs is not None
                return rhs
        pending.extend(node.children)
    raise AssertionError('original variable declaration missing')


@pytest.mark.parametrize('kind',['String','Object'])
@pytest.mark.parametrize('allow',[False,True])
def test_raw_comment_unicode_newline_cannot_prove_wrong_short_literal(kind,allow):
    # Java's eligible Unicode newline ends the comment before + "tail";
    # raw TS instead sees only "safe". No Java target program is executed.
    source='class C { void m() {\n'+kind+' result = "safe" // \\u000a + "tail"\n;\n} }\n'
    rhs=_raw_rhs(source)
    assert rhs.text==b'"safe"'
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1))
    assert index.ok is False
    assert index.rhs_at(2,'result') is None
    assert folder.fold_expr_at(None,rhs,rhs,index,allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize('marker',[r'// \u000a',r'// \\u000a',r'/* \u002a\u002f */',r'// \uuuu000a'])
def test_eligible_ineligible_or_ambiguous_raw_escape_spelling_is_unknown(marker):
    source='class C { void m() {\nString result="safe"; '+marker+'\n} }\n'
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1))
    assert index.ok is False
    assert index.rhs_at(2,'result') is None


@pytest.mark.parametrize('comment',['// ordinary ASCII comment','/* ordinary comment */','// é direct Unicode'])
def test_plain_source_literal_admission_and_original_value_kind_remain(comment):
    source='class C { void m() {\nString result="safe"; '+comment+'\n} }\n'
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1));assert index.ok
    rhs=index.rhs_at(2,'result');assert rhs is not None and rhs.text==b'"safe"'
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is str and result=='safe'


def test_plain_literal_concat_is_still_the_long_value():
    source='class C { void m() {\nString result="safe" + "tail";\n} }\n'
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1));assert index.ok
    rhs=index.rhs_at(2,'result');assert rhs is not None
    assert folder.fold_expr_at(None,rhs,rhs,index)=='safetail'


def test_existing_cfg_unicode_predicate_refusal_not_new_pruning_capability():
    source='class C { void m() {\nif (true // \\u000a && unknown()\n) { use(); }\n} }\n'
    assert build_java_intraproc_cfg(source,'m') is None
    ordinary='class C { void m() {\nif (true) { use(); }\n} }\n'
    assert build_java_intraproc_cfg(ordinary,'m') is not None


def test_guard_precedes_index_parser_admission(monkeypatch):
    def forbidden_parser():
        raise AssertionError('Unicode-unverified index must refuse before parser access')
    monkeypatch.setattr(folder,'_parser',forbidden_parser)
    source='class C { void m(){ String result="safe"; } } // \\u000a\n'
    index=folder.JavaConstIndex(source,(1,2))
    assert index.ok is False and index.rhs_at(1,'result') is None
