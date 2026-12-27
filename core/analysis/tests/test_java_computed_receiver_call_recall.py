"""Known receiver-evaluation calls survive an unknown outer method identity."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import cfg_builder_java as builder

_PINS = ("ANALYSIS_COMPUTED_RECEIVER_EXPECTED_ROOT", "ANALYSIS_COMPUTED_RECEIVER_CFG_SHA256")


@pytest.fixture(autouse=True)
def _original_origin_and_grammar():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / "core/analysis/cfg_builder_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty computed-receiver diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert builder._get_parser() is not None, "authentic Java grammar required; unavailable not a pass"


def _source(body):
    return ("class C {\nvoid m(String raw, HolderSource receiver) {\n"
            "String[] out=new String[1];\nString[][] grid=new String[1][1];\n"
            + body + "\n}\n"
            "static class Holder { String value; }\n"
            "static class HolderSource { Holder next(String raw) { return new Holder(); } }\n"
            "static Holder holder(String raw) { return new Holder(); }\n"
            "static Object holderObject(String raw) { return new Holder(); }\n"
            "static int withIndex(java.util.function.IntSupplier supplier) { return 0; }\n"
            "static int zero() { return 0; }\n"
            "static int index(String raw) { return 0; }\n"
            "static int first(String raw) { return 0; }\n"
            "static int second(String raw) { return 0; }\n"
            "static String rhs(String raw) { return raw; } }")


def _cfg(body):
    source = _source(body)
    assert not builder._get_parser().parse(source.encode("utf-8")).root_node.has_error
    cfg = builder.build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    nodes = [node for node in cfg.nodes() if node.kind == "stmt" and node.lineno == 5]
    assert len(nodes) == 1
    return cfg, nodes[0], source


@pytest.mark.parametrize("body, expected", [
    ("out[index(raw)].trim();", ["index"]),
    ("holder(raw).value.trim();", ["holder"]),
    ("grid[first(raw)][second(raw)].trim();", ["first", "second"]),
    ("out[index(raw)].substring(first(raw));", ["index", "first"]),
    ("((Holder) holderObject(raw)).value.trim();", ["holderObject"]),
    ("(new int[]{index(raw)}).toString();", ["index"]),
    ("out[index(raw)].trim().length();", ["index"]),
])
def test_original_cfg_keeps_inner_call_observations_without_outer_guess(body, expected):
    _, node, _ = _cfg(body)
    assert [site.name for site in node.call_sites] == expected
    assert node.calls == frozenset(expected)
    assert all(not site.assigned_names for site in node.call_sites)
    assert not any(name.endswith((".trim", ".substring", ".length", ".toString")) for name in node.calls)


def test_unknown_outer_result_does_not_assign_inner_index_call_to_local():
    _, node, _ = _cfg("String result=out[index(raw)].trim();")
    assert node.defs == frozenset({"result"})
    assert [site.name for site in node.call_sites] == ["index"]
    assert node.call_sites[0].assigned_names == frozenset()


def test_receiver_then_argument_source_geometry_and_order_remain_exact():
    _, node, source = _cfg("out[\n index(raw)\n].substring(first(raw));")
    assert [site.name for site in node.call_sites] == ["index", "first"]
    assert [(site.lineno, site.col_offset) for site in node.call_sites] == [(6, 1), (7, 12)]
    for site in node.call_sites:
        assert source.splitlines()[site.lineno - 1][site.col_offset:].startswith(site.name + "(raw)")
        assert site.arg_names == frozenset({"raw"})
        assert not site.assigned_names


@pytest.mark.parametrize("body, expected", [
    ("holder(raw).toString();", ["holder", "holder().toString"]),
    ("receiver.next(raw);", ["receiver.next"]),
    ("String.valueOf(raw);", ["String.valueOf"]),
])
def test_existing_plain_and_direct_call_receivers_are_not_duplicated_or_retyped(body, expected):
    _, node, _ = _cfg(body)
    assert [site.name for site in node.call_sites] == expected
    assert node.calls == frozenset(expected)


@pytest.mark.parametrize("body", ['"index(raw)".trim();', 'out[0 /* index(raw) */].trim();'])
def test_literal_and_comment_text_are_not_inner_calls(body):
    _, node, _ = _cfg(body)
    assert node.call_sites == () and node.calls == frozenset()


def test_pending_assignment_destination_calls_remain_once_in_order():
    _, node, _ = _cfg("out[index(raw)] = rhs(raw);")
    assert [site.name for site in node.call_sites] == ["index", "rhs"]
    assert all(not site.assigned_names for site in node.call_sites)
    assert node.may_escape


@pytest.mark.parametrize("body", [
    "out[withIndex(()->index(raw))].trim();",
    "out[withIndex(C::zero)].trim();",
    "new Holder() { String value=rhs(raw); }.value.trim();",
])
def test_deferred_receiver_subtrees_remain_whole_build_refusals(body):
    source = _source(body)
    assert not builder._get_parser().parse(source.encode("utf-8")).root_node.has_error
    assert builder.build_java_intraproc_cfg(source, "m") is None
