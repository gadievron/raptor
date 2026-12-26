"""An optional Java assertion must not become a mandatory CFG GEN/KILL."""
import hashlib
import logging
import os
from pathlib import Path
import pytest
from core.analysis import cfg_builder_java as builder
from core.analysis.dataflow import reaching_defs

def _is_finally_entry(node: builder.JavaCFGNode) -> bool:
    """Match the canonical empty synthetic frame, including collision IDs."""
    label, marker, serial = node.label.partition(" #")
    return (isinstance(node, builder.JavaCFGNode) and node.kind == "stmt"
            and node.lineno == -1 and label == "finally-entry"
            and (not marker or (serial.isascii() and serial.isdecimal()
                                and not serial.startswith("0")))
            and node.defs == frozenset() and node.uses == frozenset()
            and node.calls == frozenset() and node.call_sites == ()
            and node.may_escape is False)


_PINS=("ANALYSIS_ASSERT_ENABLE_ROOT","ANALYSIS_ASSERT_ENABLE_CFG_SHA256")


@pytest.fixture(autouse=True)
def _real_origins_and_grammar():
    root=Path(__file__).resolve().parents[3]
    actual=Path(builder.__file__).resolve()
    assert actual==root/"core/analysis/cfg_builder_java.py"
    pins=tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty assertion-enable diagnostic pins"
        assert Path(pins[0]).resolve()==root
        assert hashlib.sha256(actual.read_bytes()).hexdigest()==pins[1]
    assert builder._get_parser() is not None, "original Java grammar required; unavailable not a pass"


def _source(body,extra=""):
    return ("class C {\nvoid m(String raw, boolean flag, java.io.PrintWriter out) {\n"
            "String value=initial(raw);\n"+body+"\n}\n"
            "static String initial(String raw) { return raw; }\n"
            "static String changed(String raw) { return raw; }\n"
            "static void audit() {}\n"+extra+"\n}\n")


def _build(source):
    tree=builder._get_parser().parse(source.encode("utf-8"))
    assert not tree.root_node.has_error, "valid original Java source grammar required"
    return builder.build_java_intraproc_cfg(source,"m")


def _node(cfg,label):
    nodes=[n for n in cfg.nodes() if n.label==label]
    assert len(nodes)==1, (label,nodes)
    return nodes[0]


@pytest.mark.parametrize("assertion",[
    "assert (value=changed(raw)) != null;",
    "assert flag : (value=changed(raw));",
])
def test_original_rd_cannot_erase_real_assertion_disabled_definition(assertion,caplog):
    source=_source(assertion+"\nout.println(value);")
    with caplog.at_level(logging.DEBUG,logger=builder.__name__):
        cfg=_build(source)
    if cfg is None:
        # The corrected API refuses unknown assertion enablement. This is
        # explicit unsupported state, never a graph/clean-value proof.
        assert any("assertion enablement" in record.message for record in caplog.records)
        return
    initial=_node(cfg,"String value=initial(raw);")
    assertion_node=_node(cfg,assertion)
    sink=_node(cfg,"out.println(value);")
    assert initial.lineno==3 and initial.defs==frozenset({"value"})
    assert assertion_node.lineno==4 and assertion_node.defs==frozenset({"value"})
    incoming=reaching_defs(cfg).at(sink,"value")
    # This is the actual before-fix wrong-flow witness: the straight assert
    # payload kills initial, but a disabled assertion skips BOTH operands.
    assert initial in incoming, "assertion-disabled real path lost initial definition: "+repr(incoming)


@pytest.mark.parametrize("assertion",[
    "assert flag;", "assert true;", "assert false;",
    'assert flag : "detail";', "assert flag : changed(raw);",
    "assert (value=changed(raw)) != null;",
    "assert flag : (value=changed(raw));",
    "if (flag) { assert flag; }", "if (false) { assert flag; }",
    "while (flag) { assert flag; break; }",
    "try { assert flag; } catch (RuntimeException error) { audit(); }",
    "try { audit(); } finally { assert flag; }",
])
def test_assertion_construct_refuses_without_assuming_enabled_or_disabled(assertion,caplog):
    with caplog.at_level(logging.DEBUG,logger=builder.__name__):
        cfg=_build(_source(assertion+"\nout.println(value);"))
    assert cfg is None
    assert any("assertion enablement" in record.message for record in caplog.records)


def test_ordinary_assignment_still_performs_real_gen_kill_and_uses_original_calls():
    cfg=_build(_source("value=changed(raw);\nout.println(value);"))
    assert cfg is not None
    write=_node(cfg,"value=changed(raw);");sink=_node(cfg,"out.println(value);")
    assert write.defs==frozenset({"value"})
    assert reaching_defs(cfg).at(sink,"value")==frozenset({write})
    assert any(site.assigned_names==frozenset({"value"}) for site in write.call_sites)


def test_unknown_if_keeps_both_legitimate_reaching_definitions():
    cfg=_build(_source("if (flag) { value=changed(raw); }\nout.println(value);"))
    assert cfg is not None
    initial=_node(cfg,"String value=initial(raw);")
    write=_node(cfg,"value=changed(raw);");sink=_node(cfg,"out.println(value);")
    assert reaching_defs(cfg).at(sink,"value")==frozenset({initial,write})


def test_while_break_and_side_effect_condition_remain_modeled():
    cfg=_build(_source("while ((value=changed(raw)) != null) { break; }\nout.println(value);"))
    assert cfg is not None
    header=next(n for n in cfg.nodes() if n.label.startswith("while "))
    sink=_node(cfg,"out.println(value);")
    assert header.defs==frozenset({"value"})
    assert reaching_defs(cfg).at(sink,"value")==frozenset({header})
    brk=_node(cfg,"break;")
    join,=cfg.successors(brk)
    assert join.label.startswith("while-join") and not join.defs and not join.call_sites


def test_ordinary_try_catch_and_finally_calls_remain_modeled():
    cfg=_build(_source("try { audit(); } catch (RuntimeException error) { audit(); } finally { value=changed(raw); }\nout.println(value);"))
    assert cfg is not None
    write=_node(cfg,"value=changed(raw);");sink=_node(cfg,"out.println(value);")
    assert reaching_defs(cfg).at(sink,"value")==frozenset({write})


def test_unselected_sibling_assertion_and_noncode_assert_word_do_not_poison_method():
    extra="void other(boolean flag) { assert flag; }"
    cfg=_build(_source('// assert false;\nString note="assert false;";\nout.println(value);',extra))
    assert cfg is not None
    initial=_node(cfg,"String value=initial(raw);");sink=_node(cfg,"out.println(value);")
    assert reaching_defs(cfg).at(sink,"value")==frozenset({initial})


@pytest.mark.parametrize("body",[
    "outer: while(flag) { while(flag) { continue outer; } }",
    "outer: { if(flag) break outer; }",
    "try { return; } finally { audit(); }",
])
def test_existing_label_and_abrupt_finally_refusals_remain_unknown(body):
    cfg = _build(_source(body))
    if body.startswith("outer:"):
        assert cfg is None
        return
    assert cfg is not None
    abrupt, audit = _node(cfg, "return;"), _node(cfg, "audit();")
    assert abrupt.lineno == audit.lineno == 4
    seen: set[builder.JavaCFGNode] = set()
    pending: list[builder.JavaCFGNode] = [cfg.entry_node]
    while pending:
        node = pending.pop()
        if node not in seen:
            seen.add(node)
            pending.extend(cfg.successors(node))
    assert abrupt in seen and audit in seen
    frames = [node for node in cfg.successors(abrupt) if _is_finally_entry(node)]
    assert frames and any(audit in cfg.successors(frame) for frame in frames)
    assert cfg.exit_node in cfg.successors(audit)
