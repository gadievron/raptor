"""A while break cannot reexecute a condition's GEN/KILL stores."""
import hashlib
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


_PINS = ("ANALYSIS_WHILE_EXIT_EXPECTED_ROOT", "ANALYSIS_WHILE_EXIT_CFG_SHA256")


@pytest.fixture(autouse=True)
def _original_origin_and_grammar():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / "core/analysis/cfg_builder_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty while-exit diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert builder._get_parser() is not None, "authentic Java grammar required; unavailable not a pass"


def _source(body):
    return ("class C {\nvoid m(String raw, int selector, boolean flag) {\n"
            "String v=initial(raw); String w=initial(raw);\n" + body + "\n}\n"
            "static String initial(String raw) { return raw; }\n"
            "static String guard(String raw) { return raw; }\n"
            "static String changed(String raw) { return raw; }\n"
            "static String innerGuard(String raw) { return raw; }\n"
            "static String innerChanged(String raw) { return raw; }\n"
            "static String other(String raw) { return raw; }\n"
            "static void sink(String value) {} static void afterInner(String value) {}\n"
            "static void marker(String value) {} static void recover() {} static void audit() {} }")


def _cfg(body):
    source = _source(body)
    assert not builder._get_parser().parse(source.encode("utf-8")).root_node.has_error
    cfg = builder.build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    return cfg, source


def _call(cfg, name):
    nodes = [node for node in cfg.nodes() if name in node.calls]
    assert len(nodes) == 1, (name, nodes)
    return nodes[0]


def _path(cfg, start, target, forbidden=frozenset()):
    seen, pending = set(), [start]
    while pending:
        node = pending.pop()
        if node in forbidden or node in seen:
            continue
        if node == target:
            return True
        seen.add(node)
        pending.extend(cfg.successors(node))
    return False


def test_original_reaching_defs_keeps_real_body_write_after_break():
    cfg, _ = _cfg("while((v=guard(raw))!=null) {\n v=changed(raw);\n break;\n}\nsink(v);")
    header, write, sink = _call(cfg, "guard"), _call(cfg, "changed"), _call(cfg, "sink")
    assert header.defs == frozenset({"v"})
    assert write.defs == frozenset({"v"})
    assert reaching_defs(cfg).at(sink, "v") == frozenset({header, write})
    brk, = [node for node in cfg.nodes() if node.label == "break;"]
    assert _path(cfg, brk, sink, frozenset({header}))


def test_break_and_condition_exit_use_empty_join_but_body_entry_stays_first():
    cfg, _ = _cfg("while((v=guard(raw))!=null) { v=changed(raw); break; }\nsink(v);")
    header, write = _call(cfg, "guard"), _call(cfg, "changed")
    brk, = [node for node in cfg.nodes() if node.label == "break;"]
    join, = cfg.successors(brk)
    assert join.label.startswith("while-join")
    assert not join.defs and not join.uses and not join.calls and not join.call_sites
    assert list(cfg.successors(header)) == [write, join]


@pytest.mark.parametrize("tail", ["", "continue;"])
def test_normal_backedge_and_continue_still_retest_condition(tail):
    cfg, _ = _cfg("while((v=guard(raw))!=null) { v=changed(raw); " + tail + " }\nsink(v);")
    header, sink = _call(cfg, "guard"), _call(cfg, "sink")
    assert reaching_defs(cfg).at(sink, "v") == frozenset({header})
    if tail:
        cont, = [node for node in cfg.nodes() if node.label == "continue;"]
        assert tuple(cfg.successors(cont)) == (header,)
    else:
        assert header in cfg.successors(_call(cfg, "changed"))


def test_nested_whiles_keep_their_own_break_targets_and_carried_definitions():
    cfg, _ = _cfg("while((v=guard(raw))!=null) {\n"
                  " while((w=innerGuard(raw))!=null) { w=innerChanged(raw); break; }\n"
                  " afterInner(w); v=changed(raw); break;\n}\nsink(v);")
    rd = reaching_defs(cfg)
    assert rd.at(_call(cfg, "afterInner"), "w") == frozenset({_call(cfg, "innerGuard"), _call(cfg, "innerChanged")})
    assert rd.at(_call(cfg, "sink"), "v") == frozenset({_call(cfg, "guard"), _call(cfg, "changed")})
    breaks = sorted((node for node in cfg.nodes() if node.label == "break;"), key=lambda node: node.lineno)
    assert len(breaks) == 2
    targets = [tuple(cfg.successors(node)) for node in breaks]
    assert all(len(target) == 1 and target[0].label.startswith("while-join") for target in targets)
    assert targets[0] != targets[1]


def test_switch_breaks_do_not_exit_while_and_while_break_preserves_both_writes():
    cfg, _ = _cfg("while((v=guard(raw))!=null) {\n"
                  " switch(selector) { case 0: v=changed(raw); break; default: v=other(raw); break; }\n"
                  " marker(v); break;\n}\nsink(v);")
    switch_breaks = [node for node in cfg.nodes() if node.label.startswith("break;") and any(target.label.startswith("switch-end") for target in cfg.successors(node))]
    assert len(switch_breaks) == 2
    assert reaching_defs(cfg).at(_call(cfg, "sink"), "v") == frozenset({_call(cfg, "guard"), _call(cfg, "changed"), _call(cfg, "other")})


@pytest.mark.parametrize("condition", ["true", "false"])
def test_literal_constant_conditions_select_exact_exit_definitions(condition):
    cfg, _ = _cfg("while(" + condition + ") { v=changed(raw); break; }\nsink(v);")
    # Explicit transition from the old liberal-loop policy: the shared
    # literal-predicate refinement selects one exact reaching-definition set.
    # The false AST fixture is retained only as legacy policy coverage;
    # while(false) is not a valid Java causal witness (unreachable body).
    initial, = [node for node in cfg.nodes()
                if "initial" in node.calls and "v" in node.defs]
    changed = _call(cfg, "changed")
    defs = reaching_defs(cfg).at(_call(cfg, "sink"), "v")
    assert defs == frozenset({changed} if condition == "true" else {initial})
    assert "loop:literal-constant" in cfg.build_notes
    brk, = [node for node in cfg.nodes() if node.label == "break;"]
    join, = cfg.successors(brk)
    assert join.label.startswith("while-join")
    assert not join.defs and not join.call_sites
    assert _path(cfg, brk, _call(cfg, "sink"))


def test_empty_while_body_preserves_condition_exit():
    cfg, _ = _cfg("while(flag) {}\nsink(v);")
    header, = [node for node in cfg.nodes() if node.label.startswith("while ")]
    assert any(node.label.startswith("while-join") for node in cfg.successors(header))
    assert _path(cfg, cfg.entry, _call(cfg, "sink"))


def test_condition_and_body_ambient_catch_edges_remain():
    cfg, _ = _cfg("try { while((v=guard(raw))!=null) { v=changed(raw); break; } }\n"
                  "catch(RuntimeException failure) { recover(); }\nsink(v);")
    catch, = [node for node in cfg.nodes() if node.label.startswith("catch ")]
    assert catch in cfg.successors(_call(cfg, "guard"))
    assert catch in cfg.successors(_call(cfg, "changed"))


def test_condition_calls_keep_original_source_sites():
    cfg, source = _cfg("while(\n (v=guard(raw))!=null\n) { v=changed(raw); break; }\nsink(v);")
    header = _call(cfg, "guard")
    assert header.lineno == 4
    site, = header.call_sites
    assert site.lineno == 5
    assert source.splitlines()[site.lineno - 1][site.col_offset:].startswith("guard(raw)")
    assert site.assigned_names == frozenset()


@pytest.mark.parametrize("body", [
    "while((v=guard(raw))!=null) { try { v=changed(raw); break; } finally { audit(); } } sink(v);",
    "outer: while((v=guard(raw))!=null) { v=changed(raw); break outer; } sink(v);",
])
def test_existing_finally_and_label_refusals_are_not_relaxed(body):
    source = _source(body)
    assert not builder._get_parser().parse(source.encode("utf-8")).root_node.has_error
    cfg = builder.build_java_intraproc_cfg(source, "m")
    if body.startswith("outer:"):
        assert cfg is None
        return
    assert cfg is not None
    header, write, audit, sink = (_call(cfg, name)
                                 for name in ("guard", "changed", "audit", "sink"))
    abrupt, = [node for node in cfg.nodes() if node.label == "break;"]
    assert _path(cfg, cfg.entry, abrupt)
    frames = [node for node in cfg.successors(abrupt) if _is_finally_entry(node)]
    assert frames and any(audit in cfg.successors(frame) for frame in frames)
    targets = [node for node in cfg.successors(abrupt)
               if not _is_finally_entry(node) and node is not cfg.exit_node]
    join, = targets
    assert join.lineno == -1 and join.label == "while-join"
    assert not join.defs and not join.uses and not join.calls and not join.call_sites
    assert join in cfg.successors(audit) and cfg.exit_node in cfg.successors(audit)
    assert header not in cfg.successors(abrupt)
    assert _path(cfg, abrupt, sink, frozenset({header}))
    assert reaching_defs(cfg).at(sink, "v") == frozenset({header, write})
