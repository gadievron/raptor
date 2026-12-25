"""Enhanced-for iterable stores execute once, preserving loop-carried facts."""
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


_PINS = ("ANALYSIS_ENHANCED_FOR_EXPECTED_ROOT", "ANALYSIS_ENHANCED_FOR_CFG_SHA256")


@pytest.fixture(autouse=True)
def _original_origin_and_grammar():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / "core/analysis/cfg_builder_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty enhanced-for diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert builder._get_parser() is not None, "authentic Java grammar required; unavailable is not a pass"


def _source(body):
    return ("class C { void m() {\n" + body + "\n}\n"
            "static String initial() { return \"initial\"; }\n"
            "static String once() { return \"once\"; }\n"
            "static String next() { return \"next\"; }\n"
            "static String innerOnce() { return \"inner\"; }\n"
            "static String innerNext() { return \"nextInner\"; }\n"
            "static String[] values(String value) { return new String[]{value,value}; }\n"
            "static String[] innerValues(String value) { return new String[]{value,value}; }\n"
            "static void sink(String value) {} static void innerSink(String value) {}\n"
            "static void after(String value) {} static void recover() {} }")


def _cfg(body):
    source = _source(body)
    cfg = builder.build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    return cfg


def _call(cfg, name):
    matches = [node for node in cfg.nodes() if name in node.calls]
    assert len(matches) == 1, (name, matches)
    return matches[0]


def _reachable(cfg, start, target, *, nonempty=False, forbidden=frozenset()):
    pending = list(cfg.successors(start)) if nonempty else [start]
    seen = set()
    while pending:
        node = pending.pop()
        if node in forbidden or node in seen:
            continue
        if node == target:
            return True
        seen.add(node)
        pending.extend(cfg.successors(node))
    return False


@pytest.mark.parametrize("tail", ["", "continue;"])
def test_loop_carried_definition_reaches_sink_after_iterable_evaluated_once(tail):
    cfg = _cfg("String v=initial();\nfor(String item: values(v=once())) {\n sink(v);\n v=next();\n" + tail + "\n}\nafter(v);")
    once, later, sink = _call(cfg, "once"), _call(cfg, "next"), _call(cfg, "sink")
    assert once.defs == frozenset({"v"})
    assert reaching_defs(cfg).at(sink, "v") == frozenset({once, later})
    assert not _reachable(cfg, once, once, nonempty=True)
    assert _reachable(cfg, later, sink, forbidden=frozenset({once}))


def test_continue_targets_iteration_header_not_iterable_expression():
    cfg = _cfg("String v=initial();\nfor(String item: values(v=once())) { v=next(); continue; }\nafter(v);")
    continuation, = [node for node in cfg.nodes() if node.label.startswith("continue")]
    target, = cfg.successors(continuation)
    assert target.defs == frozenset({"item"})
    assert not target.calls and not target.call_sites
    assert _call(cfg, "once") not in cfg.successors(continuation)


def test_break_can_exit_without_reexecuting_iterable():
    cfg = _cfg("String v=initial();\nfor(String item: values(v=once())) { sink(v); break; }\nafter(v);")
    once, after = _call(cfg, "once"), _call(cfg, "after")
    brk, = [node for node in cfg.nodes() if node.label.startswith("break")]
    assert _reachable(cfg, brk, after, forbidden=frozenset({once}))
    assert reaching_defs(cfg).at(after, "v") == frozenset({once})


def test_zero_iteration_path_still_evaluates_iterable_before_after():
    cfg = _cfg("String v=initial();\nfor(String item: values(v=once())) { sink(item); }\nafter(v);")
    once, after, sink = _call(cfg, "once"), _call(cfg, "after"), _call(cfg, "sink")
    assert _reachable(cfg, once, after, forbidden=frozenset({sink}))
    assert not _reachable(cfg, cfg.entry, after, forbidden=frozenset({once}))
    assert reaching_defs(cfg).at(after, "v") == frozenset({once})


def test_nested_loop_headers_do_not_kill_each_others_carried_stores():
    cfg = _cfg("String v=initial(); String w=initial();\nfor(String item: values(v=once())) {\n for(String other: innerValues(w=innerOnce())) { innerSink(w); w=innerNext(); }\n sink(v); v=next();\n}\nafter(v);")
    rd = reaching_defs(cfg)
    assert rd.at(_call(cfg, "sink"), "v") == frozenset({_call(cfg, "once"), _call(cfg, "next")})
    assert rd.at(_call(cfg, "innerSink"), "w") == frozenset({_call(cfg, "innerOnce"), _call(cfg, "innerNext")})


def test_iterable_and_iteration_keep_liberal_ambient_catch_edges():
    cfg = _cfg("String v=initial();\ntry { for(String item: values(v=once())) { sink(item); } } catch(RuntimeException failure) { recover(); }\nafter(v);")
    catch, = [node for node in cfg.nodes() if node.label.startswith("catch ")]
    once = _call(cfg, "once")
    header, = [node for node in cfg.nodes() if node.label.startswith("for item :")]
    assert catch in cfg.successors(once)
    assert catch in cfg.successors(header)


def test_expression_calls_and_source_sites_remain_on_original_iterable_line():
    cfg = _cfg("String v=initial();\nfor(String item:\n values(v=once())) { sink(item); }\nafter(v);")
    once = _call(cfg, "once")
    assert once.calls == frozenset({"once", "values"})
    assert once.lineno == 4
    assert {site.lineno for site in once.call_sites} == {4}
    header, = [node for node in cfg.nodes() if node.label.startswith("for item :")]
    assert header.lineno == 3 and header.defs == frozenset({"item"})
    assert reaching_defs(cfg).at(_call(cfg, "sink"), "item") == frozenset({header})


def test_plain_iterable_has_no_synthetic_variable_or_protocol_calls():
    cfg = _cfg("String[] all=values(initial());\nfor(String item: all) { sink(item); }\nafter(initial());")
    header, = [node for node in cfg.nodes() if node.label.startswith("for item :")]
    assert header.defs == frozenset({"item"}) and not header.calls
    assert not any("iterator" in name or "hasNext" in name for node in cfg.nodes() for name in node.calls)


@pytest.mark.parametrize("body", [
    "String v=initial(); outer: for(String item: values(v=once())) { break outer; }",
    "String v=initial(); for(String item: values(v=once())) { try { return; } finally { recover(); } }",
])
def test_existing_unsupported_jumps_and_abrupt_finally_still_refuse(body):
    cfg = builder.build_java_intraproc_cfg(_source(body), "m")
    if "outer:" in body:
        assert cfg is None
        return
    assert cfg is not None
    once, cleanup = _call(cfg, "once"), _call(cfg, "recover")
    abrupt, = [node for node in cfg.nodes() if node.label == "return;"]
    assert abrupt.lineno == cleanup.lineno == 2
    assert _reachable(cfg, cfg.entry_node, abrupt)
    frames = [node for node in cfg.successors(abrupt) if _is_finally_entry(node)]
    assert frames and any(cleanup in cfg.successors(frame) for frame in frames)
    assert cfg.exit_node in cfg.successors(cleanup)
    assert not _reachable(cfg, once, once, nonempty=True)
    assert reaching_defs(cfg).at(cleanup, "v") == frozenset({once})


def test_raw_unicode_source_geometry_refusal_preserved():
    assert builder.build_java_intraproc_cfg(_source("//\\u000a\nfor(String item: values(initial())) { sink(item); }"), "m") is None
