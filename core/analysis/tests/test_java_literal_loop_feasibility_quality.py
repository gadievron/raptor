"""Literal loop feasibility is zero-credit predicate-pruning breadth."""
from pathlib import Path
import pytest
from core.analysis import cfg_builder_java as builder
from core.analysis.dataflow import reaching_defs

_FALSE='"a".equals("b")'
_TRUE='"a".equals("a")'


@pytest.fixture(autouse=True)
def _real_origin_and_grammar():
    root=Path(__file__).resolve().parents[3]
    assert Path(builder.__file__).resolve()==root/"core/analysis/cfg_builder_java.py"
    assert builder._get_parser() is not None, "original Java grammar required; unavailable not a pass"


def _build(body,prefix="",suffix=""):
    source=(prefix+"class C {\nvoid m(String raw, boolean flag, java.io.PrintWriter out) {\nString value=initial(raw);\n"+body+"\n}\nstatic String initial(String raw){return raw;}\nstatic String changed(String raw){return raw;}\nstatic boolean predicate(String raw){return raw!=null;}\nstatic void audit(){}\n"+suffix+"}\n")
    assert not builder._get_parser().parse(source.encode()).root_node.has_error
    cfg=builder.build_java_intraproc_cfg(source,"m")
    assert cfg is not None
    return cfg


def _node(cfg,label):
    rows=[n for n in cfg.nodes() if n.label==label]
    assert len(rows)==1,(label,rows)
    return rows[0]


def _defs(cfg):
    return reaching_defs(cfg).at(_node(cfg,"out.println(value);"),"value")


@pytest.mark.parametrize("loop",[
    'while ("a".equals("b")) { value=changed(raw); }',
    'for (;"a".equals("b");value=changed(raw)) { value=changed(raw); }',
])
def test_original_rd_excludes_real_never_entered_body_and_updates(loop):
    cfg=_build(loop+"\nout.println(value);")
    initial=_node(cfg,"String value=initial(raw);")
    assert _defs(cfg)==frozenset({initial})
    assert "loop:literal-constant" in cfg.build_notes
    # Dead GEN nodes remain raw inventory but original RD entry-reachability
    # must keep them out of the fixpoint, including residual backedges.
    rd=reaching_defs(cfg)
    for node in cfg.nodes():
        if node!=initial and "value" in node.defs:
            assert not rd.at(node,"value")


def test_do_false_predicate_keeps_first_body_but_no_second_iteration_edge():
    cfg=_build('do { value=changed(raw); } while ("a".equals("b"));\nout.println(value);')
    write=_node(cfg,"value=changed(raw);")
    assert _defs(cfg)==frozenset({write})
    condition=next(n for n in cfg.nodes() if n.label.startswith("do-while "))
    assert len(cfg.successors(condition))==1
    assert cfg.successors(condition)[0].label.startswith("do-while-join")


@pytest.mark.parametrize("loop",[
    'while ("a".equals("b")) {}',
    'for (;"a".equals("b");) {}',
])
def test_empty_body_selfedge_false_branch_is_pruned(loop):
    cfg=_build(loop+"\nout.println(value);")
    initial=_node(cfg,"String value=initial(raw);")
    assert _defs(cfg)==frozenset({initial})
    header=next(n for n in cfg.nodes() if n.label.startswith(("while ","for ")))
    assert header not in cfg.successors(header)


@pytest.mark.parametrize("loop",[
    'while ("a".equals("a")) { value=changed(raw); break; }',
    'for (;"a".equals("a");) { value=changed(raw); break; }',
    'do { value=changed(raw); break; } while ("a".equals("a"));',
])
def test_known_true_condition_removes_only_false_exit_not_break(loop):
    cfg=_build(loop+"\nout.println(value);")
    write=_node(cfg,"value=changed(raw);")
    assert _defs(cfg)==frozenset({write})
    brk=_node(cfg,"break;")
    assert cfg.successors(brk)[0].label.endswith("join")


def test_continue_and_for_update_go_to_original_targets():
    cfg=_build('for (;"a".equals("a");value=changed(raw)) { if(flag) break; continue; }\nout.println(value);')
    cont=_node(cfg,"continue;");update=_node(cfg,"value=changed(raw)")
    assert cfg.successors(cont)==(update,)
    header=next(n for n in cfg.nodes() if n.label.startswith("for "))
    assert cfg.successors(update)==(header,)
    assert all(not n.label.startswith("for-join") for n in cfg.successors(header))


@pytest.mark.parametrize("condition",["flag","predicate(raw)","value!=null"])
def test_unknown_or_variable_condition_keeps_original_liberal_paths(condition):
    cfg=_build("while ("+condition+") { value=changed(raw); flag=false; }\nout.println(value);")
    initial=_node(cfg,"String value=initial(raw);");write=_node(cfg,"value=changed(raw);")
    assert _defs(cfg)==frozenset({initial,write})
    assert "loop:all-branches" in cfg.build_notes


def test_closed_predicate_has_no_variable_invariance_or_condition_effect_guess():
    cfg=_build('while ((value=changed(raw))!=null) { break; }\nout.println(value);')
    header=next(n for n in cfg.nodes() if n.label.startswith("while "))
    assert _defs(cfg)==frozenset({header})
    assert "loop:all-branches" in cfg.build_notes


def test_ambient_catch_and_finally_edges_are_not_pruned():
    cfg=_build('try { while ("a".equals("b")) { value=changed(raw); } } catch (RuntimeException error) { value=changed(raw); } finally { audit(); }\nout.println(value);')
    header=next(n for n in cfg.nodes() if n.label.startswith("while "))
    assert any(n.label.startswith("catch ") for n in cfg.successors(header))
    assert any(n.label=="audit();" for n in cfg.nodes())
    assert len(_defs(cfg))==2


@pytest.mark.parametrize("prefix",["//é\n","// "+"x"*65536+"\n"])
def test_new_source_admission_nonascii_or_size_uncertainty_keeps_old_edges(prefix):
    cfg=_build('while ("a".equals("b")) { value=changed(raw); }\nout.println(value);',prefix)
    assert len(_defs(cfg))==2
    assert "loop:literal-constant" not in cfg.build_notes
