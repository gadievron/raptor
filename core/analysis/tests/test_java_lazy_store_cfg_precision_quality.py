"""Optional boolean/ternary stores cannot be mandatory Java CFG GEN/KILL."""
import hashlib
import logging
import os
from pathlib import Path
import pytest
from core.analysis import cfg_builder_java as builder
from core.analysis.dataflow import reaching_defs

_PINS=("ANALYSIS_LAZY_STORE_ROOT","ANALYSIS_LAZY_STORE_CFG_SHA256")


@pytest.fixture(autouse=True)
def _real_origin_and_grammar():
    root=Path(__file__).resolve().parents[3];actual=Path(builder.__file__).resolve()
    assert actual==root/"core/analysis/cfg_builder_java.py"
    pins=tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty lazy-store diagnostic pins"
        assert Path(pins[0]).resolve()==root
        assert hashlib.sha256(actual.read_bytes()).hexdigest()==pins[1]
    assert builder._get_parser() is not None, "original Java grammar required; unavailable not a pass"


def _source(body):
    return ("class C {\nvoid m(String raw, boolean flag, java.io.PrintWriter out) {\n"
            "String value=initial(raw);\nint count=7;\n"+body+"\n}\n"
            "static String initial(String raw) { return raw; }\n"
            "static String changed(String raw) { return raw; }\n"
            "static boolean predicate(String raw) { return raw!=null; }\n"
            "static void consume(String value) {} static void audit() {}\n}\n")


def _build(body):
    source=_source(body)
    tree=builder._get_parser().parse(source.encode())
    assert not tree.root_node.has_error, "valid original Java grammar required"
    return builder.build_java_intraproc_cfg(source,"m")


def _node(cfg,label):
    nodes=[n for n in cfg.nodes() if n.label==label]
    assert len(nodes)==1,(label,nodes)
    return nodes[0]


@pytest.mark.parametrize("body",[
    "if (flag && (value=changed(raw))!=null) {}",
    "if (flag || (value=changed(raw))!=null) {}",
    "boolean ignored=flag && ((value=changed(raw))!=null);",
    "flag=flag || ((value=changed(raw))!=null);",
    "String selected=flag ? (value=changed(raw)) : value;",
    "String selected=flag ? value : (value=changed(raw));",
    "consume(flag ? (value=changed(raw)) : value);",
])
def test_original_rd_cannot_erase_real_skipped_operand_definition(body,caplog):
    with caplog.at_level(logging.DEBUG,logger=builder.__name__):
        cfg=_build(body+"\nout.println(value);")
    if cfg is None:
        assert any("conditionally evaluated store" in record.message for record in caplog.records)
        return
    initial=_node(cfg,"String value=initial(raw);")
    sink=_node(cfg,"out.println(value);")
    assert initial.lineno==3 and initial.defs==frozenset({"value"})
    assert any("value" in node.defs and node!=initial for node in cfg.nodes())
    definitions=reaching_defs(cfg).at(sink,"value")
    assert initial in definitions, "real short-circuited/unchosen-arm path lost initial definition: "+repr(definitions)


@pytest.mark.parametrize("body",[
    "if (flag && (value=changed(raw))!=null) {}",
    "if (flag || (value=changed(raw))!=null) {}",
    "boolean ignored=flag && ((value=changed(raw))!=null);",
    "flag=flag || ((value=changed(raw))!=null);",
    "String selected=flag ? (value=changed(raw)) : value;",
    "String selected=flag ? value : (value=changed(raw));",
    "if (flag && ++count>0) {}", "if (flag || count++>0) {}",
    "int selected=flag ? ++count : count;",
    "while (flag && (value=changed(raw))!=null) { break; }",
    "for (;flag || count++>0;) { break; }",
    "try { if (flag && ++count>0) {} } finally { audit(); }",
])
def test_lazy_store_construct_explicitly_refuses_without_effect_or_flag_guess(body,caplog):
    with caplog.at_level(logging.DEBUG,logger=builder.__name__):
        cfg=_build(body+"\nout.println(value);")
    assert cfg is None
    assert any("conditionally evaluated store" in record.message for record in caplog.records)


@pytest.mark.parametrize("body",[
    "if (((value=changed(raw))!=null) && flag) {}",
    "if (((value=changed(raw))!=null) || flag) {}",
    "String selected=((value=changed(raw))!=null) ? value : raw;",
])
def test_always_evaluated_left_or_ternary_condition_store_stays_mandatory(body):
    cfg=_build(body+"\nout.println(value);")
    assert cfg is not None
    initial=_node(cfg,"String value=initial(raw);");sink=_node(cfg,"out.println(value);")
    definitions=reaching_defs(cfg).at(sink,"value")
    assert initial not in definitions
    assert len(definitions)==1 and "value" in next(iter(definitions)).defs


@pytest.mark.parametrize("body",[
    "if (flag && predicate(raw)) { audit(); }",
    "if (flag || predicate(raw)) { audit(); }",
    "String selected=flag ? value : raw;",
    "if ((flag && predicate(raw)) || flag) { audit(); }",
])
def test_pure_no_store_lazy_expressions_keep_ordinary_cfg_and_initial_def(body):
    cfg=_build(body+"\nout.println(value);")
    assert cfg is not None
    initial=_node(cfg,"String value=initial(raw);");sink=_node(cfg,"out.println(value);")
    assert reaching_defs(cfg).at(sink,"value")==frozenset({initial})


def test_ordinary_assignment_call_and_unconditional_condition_stores_unchanged():
    cfg=_build("value=changed(raw);\nif ((value=changed(raw))!=null) { audit(); }\nout.println(value);")
    assert cfg is not None
    condition=next(n for n in cfg.nodes() if n.label.startswith("if "))
    sink=_node(cfg,"out.println(value);")
    assert reaching_defs(cfg).at(sink,"value")==frozenset({condition})
    write=_node(cfg,"value=changed(raw);")
    assert any(site.assigned_names==frozenset({"value"}) for site in write.call_sites)


def test_no_new_assertion_or_label_admission_and_comment_operator_text_is_noncode():
    assert _build("assert flag;") is None
    assert _build("outer: while(flag) { continue outer; }") is None
    cfg=_build('// if (flag && ++count>0) {}\nString note="flag ? ++count : count";\nout.println(value);')
    assert cfg is not None
    initial=_node(cfg,"String value=initial(raw);");sink=_node(cfg,"out.println(value);")
    assert reaching_defs(cfg).at(sink,"value")==frozenset({initial})
