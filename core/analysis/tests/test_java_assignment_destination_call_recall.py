"""Calls computing a Java assignment destination remain source observations."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import cfg_builder_java as builder

_PINS = ("ANALYSIS_DESTINATION_EXPECTED_ROOT", "ANALYSIS_DESTINATION_CFG_SHA256")


@pytest.fixture(autouse=True)
def _original_origin_and_grammar():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / "core/analysis/cfg_builder_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty destination-call diagnostic pins"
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
            "static Holder with(java.util.function.IntSupplier supplier) { return new Holder(); }\n"
            "static int zero() { return 0; }\n"
            "static int index(String raw) { return 0; }\n"
            "static int first(String raw) { return 0; }\n"
            "static int second(String raw) { return 0; }\n"
            "static int rhsInt(String raw) { return 1; }\n"
            "static String rhs(String raw) { return raw; }\n"
            "static void consume(int index, String value) {} }")


def _cfg(body):
    source = _source(body)
    tree = builder._get_parser().parse(source.encode("utf-8"))
    assert not tree.root_node.has_error, "fixture must use complete authentic Java syntax"
    cfg = builder.build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    return cfg, source


def _rhs_node(cfg, name="rhs"):
    nodes = [node for node in cfg.nodes() if name in node.calls]
    assert len(nodes) == 1
    return nodes[0]


@pytest.mark.parametrize("body, expected", [
    ("out[index(raw)] = rhs(raw);", ["index", "rhs"]),
    ("holder(raw).value = rhs(raw);", ["holder", "rhs"]),
    ("grid[first(raw)][second(raw)] = rhs(raw);", ["first", "second", "rhs"]),
    ("holder(rhs(raw)).value = rhsInt(raw) + raw;", ["rhs", "holder", "rhsInt"]),
    ("new Holder().value = rhs(raw);", ["new Holder", "rhs"]),
])
def test_destination_calls_and_rhs_keep_source_evaluation_order(body, expected):
    cfg, _ = _cfg(body)
    node = _rhs_node(cfg)
    assert [site.name for site in node.call_sites] == expected
    assert node.calls == frozenset(expected)
    assert all(not site.assigned_names for site in node.call_sites)
    assert node.may_escape is True


def test_destination_argument_geometry_and_names_remain_original():
    body = "out[\n index(raw)\n] = rhs(raw);"
    cfg, source = _cfg(body)
    node = _rhs_node(cfg)
    sites = {site.name: site for site in node.call_sites}
    for name in ("index", "rhs"):
        site = sites[name]
        line = source.splitlines()[site.lineno - 1]
        assert line[site.col_offset:].startswith(name + "(raw)")
        assert site.arg_names == frozenset({"raw"})
        assert site.assigned_names == frozenset()
    assert sites["index"].lineno == 6 and sites["rhs"].lineno == 7
    assert "raw" in node.uses and "out" in node.uses


def test_compound_array_store_adds_no_output_capture():
    cfg, _ = _cfg("int[] numbers=new int[1];\nnumbers[index(raw)] += rhsInt(raw);")
    node = _rhs_node(cfg, "rhsInt")
    assert [site.name for site in node.call_sites] == ["index", "rhsInt"]
    assert all(not site.assigned_names for site in node.call_sites)
    assert "numbers" in node.defs and "numbers" in node.uses
    assert node.may_escape


def test_nested_index_assignment_keeps_definer_but_never_borrows_call_return_identity():
    cfg, _ = _cfg("int i=0;\nout[(i=index(raw))] = rhs(raw);")
    node = _rhs_node(cfg)
    assert node.calls == frozenset({"index", "rhs"})
    assert "i" in node.defs
    assert all(not site.assigned_names for site in node.call_sites)


def test_ordinary_local_assignment_preserves_its_existing_rhs_capture():
    cfg, _ = _cfg("String local;\nlocal = rhs(raw);")
    node = _rhs_node(cfg)
    assert [site.name for site in node.call_sites] == ["rhs"]
    assert node.call_sites[0].assigned_names == frozenset({"local"})
    assert node.defs == frozenset({"local"}) and not node.may_escape


def test_normal_expression_call_walk_is_unchanged():
    cfg, _ = _cfg("consume(index(raw), rhs(raw));")
    node = _rhs_node(cfg)
    assert [site.name for site in node.call_sites] == ["index", "rhs", "consume"]
    assert all(not site.assigned_names for site in node.call_sites)


def test_dynamic_destination_receiver_stays_lexical_not_guessed_type_identity():
    cfg, _ = _cfg("receiver.next(raw).value = rhs(raw);")
    node = _rhs_node(cfg)
    assert [site.name for site in node.call_sites] == ["receiver.next", "rhs"]
    assert all(not site.assigned_names for site in node.call_sites)
    assert node.may_escape


@pytest.mark.parametrize("body", [
    "with(()->index(raw)).value = rhs(raw);",
    "with(C::zero).value = rhs(raw);",
    "new Holder() { String value=rhs(raw); }.value = rhs(raw);",
])
def test_deferred_or_anonymous_destination_contexts_still_refuse(body):
    source = _source(body)
    assert not builder._get_parser().parse(source.encode("utf-8")).root_node.has_error
    assert builder.build_java_intraproc_cfg(source, "m") is None
