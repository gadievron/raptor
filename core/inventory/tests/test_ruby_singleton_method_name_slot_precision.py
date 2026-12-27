"""Source declaration slots only; no Ruby program executes."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
import core.inventory.call_graph as graph_module
import core.inventory.extractors as extractor_module
from core.inventory.call_graph import FileCallGraph, extract_call_graph_ruby
from core.inventory.extractors import FunctionInfo, TreeSitterExtractor, extract_items

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, graph_sha=None, extractor_sha=None):
    pairs = ((graph_module, "core/inventory/call_graph.py", graph_sha),
             (extractor_module, "core/inventory/extractors.py", extractor_sha))
    for module, relative, _ in pairs:
        assert Path(module.__file__).resolve() == SRC / relative
    if any(v is not None for v in (root, graph_sha, extractor_sha)):
        assert all(v is not None for v in (root, graph_sha, extractor_sha)), "partial origin pin"
        assert Path(root).resolve() == SRC
        for module, _, expected in pairs:
            assert hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() == expected


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_RUBY_NAME_ROOT"), os.getenv("ANALYSIS_RUBY_NAME_GRAPH_SHA"),
            os.getenv("ANALYSIS_RUBY_NAME_EXTRACTOR_SHA"))


def _observe(source):
    cache = {}
    items = extract_items("src/app.rb", "ruby", source, _tree_cache=cache)
    root = cache["tree"].root_node
    direct = TreeSitterExtractor("ruby").extract("src/app.rb", source, _tree=cache["tree"])
    graph = extract_call_graph_ruby(source)
    encoded = graph.to_dict()
    return root, direct, items, graph, FileCallGraph.from_dict(encoded)


def _nodes(root):
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.children))


def test_singleton_identifier_receiver_is_not_the_method_name():
    source = ('object = Object.new\n'
              'def object.helper(value)\n'
              '  target(value)\n'
              'end\n'
              'def target(value); value; end\n')
    root, direct, items, graph, restored = _observe(source)
    declaration = next(n for n in root.children if n.type == "singleton_method")
    assert not root.has_error
    assert declaration.child_by_field_name("name").text == b"helper"
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [
        ("helper", 2, 4), ("target", 5, 5)]
    call = next(c for c in graph.calls if c.chain == ["target"])
    assert (call.line, call.caller) == (3, "helper")
    # Parameter completeness is not added here: preserve the ordinary Ruby path.
    assert direct[0].metadata.parameters == direct[1].metadata.parameters == []
    assert [i.to_dict() for i in items if i.kind == "function"] == [i.to_dict() for i in direct]
    assert FunctionInfo.from_dict(direct[0].to_dict()).to_dict() == direct[0].to_dict()
    assert restored.to_dict() == graph.to_dict()


@pytest.mark.parametrize("prefix,header", [
    ("", "def helper(value)"),
    ("", "def self.helper(value)"),
    ("class Box; end\n", "def Box.helper(value)"),
    ("object = Object.new\n", "def object.helper(value)"),
    ("@object = Object.new\n", "def @object.helper(value)"),
], ids=["ordinary", "self", "constant", "identifier", "instance-variable"])
def test_existing_receiver_forms_preserve_actual_method_identity(prefix, header):
    source = prefix + header + "\n target(value)\nend\ndef target(value);value;end\n"
    root, direct, items, graph, restored = _observe(source)
    assert not root.has_error
    assert [f.name for f in direct] == ["helper", "target"]
    call = next(c for c in graph.calls if c.chain == ["target"])
    assert call.caller == "helper"
    assert [i.to_dict() for i in items if i.kind == "function"] == [i.to_dict() for i in direct]
    assert restored.to_dict() == graph.to_dict()


def test_nested_receiver_expression_does_not_vouch_for_receiver_type():
    source = 'def service.helper(value)\n target(value)\nend\ndef target(value);value;end\n'
    root, direct, items, graph, restored = _observe(source)
    declaration = next(n for n in root.children if n.type == "singleton_method")
    assert not root.has_error
    assert declaration.child_by_field_name("name").text == b"helper"
    assert [f.name for f in direct] == ["helper", "target"]
    call = next(c for c in graph.calls if c.chain == ["target"])
    assert (call.caller, call.receiver_type, call.receiver_class) == ("helper", None, None)
    assert restored.to_dict() == graph.to_dict()


def test_operator_inventory_name_uses_name_slot_without_new_graph_operator_support():
    source = 'object = Object.new\ndef object.+(value)\n target(value)\nend\ndef target(value);value;end\n'
    root, direct, items, graph, restored = _observe(source)
    declaration = next(n for n in root.children if n.type == "singleton_method")
    assert not root.has_error
    assert declaration.child_by_field_name("name").type == "operator"
    assert [f.name for f in direct] == ["+", "target"]
    call = next(c for c in graph.calls if c.chain == ["target"])
    assert call.caller == "<anon>"
    assert restored.to_dict() == graph.to_dict()


def test_malformed_missing_name_cannot_borrow_receiver_identifier():
    source = 'object = Object.new\ndef object.\n'
    root, direct, items, graph, restored = _observe(source)
    assert root.has_error
    assert not any(f.name == "object" for f in direct)
    assert not any(c.caller == "object" for c in graph.calls)
    assert restored.to_dict() == graph.to_dict()


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,graph_sha,extractor_sha", [
    (str(SRC), None, None), (None, "0" * 64, None), (None, None, "0" * 64),
    (str(SRC), "0" * 64, None), (str(SRC), None, "0" * 64), (None, "0" * 64, "0" * 64),
], ids=["root", "graph", "extractor", "root-graph", "root-extractor", "two-shas"])
def test_partial_pins_refused(root, graph_sha, extractor_sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, graph_sha, extractor_sha)


def test_singleton_body_call_uses_method_name_before_inventory_assertions():
    source = ('object = Object.new\n'
              'def object.helper(value)\n'
              '  target(value)\n'
              'end\n'
              'def target(value); value; end\n')
    root, direct, items, graph, restored = _observe(source)
    declaration = next(n for n in root.children if n.type == "singleton_method")
    assert not root.has_error
    assert declaration.child_by_field_name("name").text == b"helper"
    call = next(c for c in graph.calls if c.chain == ["target"])
    assert (call.line, call.caller) == (3, "helper")
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [
        ("helper", 2, 4), ("target", 5, 5)]
    assert restored.to_dict() == graph.to_dict()
