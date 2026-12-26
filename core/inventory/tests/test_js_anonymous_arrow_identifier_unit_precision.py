"""Anonymous JavaScript identifiers do not name inventory declarations."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
import core.inventory.extractors as module
from core.inventory.extractors import FunctionInfo, TreeSitterExtractor, extract_items

SRC = Path(__file__).resolve().parents[3]
PREFIX = "function consume(callback){ return callback(1); }\n"


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/extractors.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_JS_ANON_ARROW_ROOT"), os.getenv("ANALYSIS_JS_ANON_ARROW_SHA"))


def _observe(source):
    cache = {}
    items = extract_items("src/app.js", "javascript", source, _tree_cache=cache)
    root = cache["tree"].root_node
    direct = TreeSitterExtractor("javascript").extract("src/app.js", source, _tree=cache["tree"])
    return root, direct, items


def _nodes(root):
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.children))


def _project(items):
    return [i.to_dict() for i in items if i.kind == "function"]


def test_anonymous_arrow_parameter_is_not_a_function_declaration_name():
    source = PREFIX + "consume(value => value);\n"
    root, direct, items = _observe(source)
    arrow = next(n for n in _nodes(root) if n.type == "arrow_function")
    assert not root.has_error
    assert arrow.child_by_field_name("name") is None
    assert arrow.child_by_field_name("parameter").type == "identifier"
    assert arrow.child_by_field_name("parameter").text == b"value"
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [("consume", 1, 1)]
    assert _project(items) == _project(direct)
    assert any(i.kind == "top_level" and i.line_start <= 2 <= i.line_end for i in items)
    assert FunctionInfo.from_dict(direct[0].to_dict()).to_dict() == direct[0].to_dict()


@pytest.mark.parametrize("statement,expected", [
    ("consume(value => value);", ["consume"]),
    ("(value => value)(1);", ["consume"]),
    ("const callbacks = [value => value];", ["consume"]),
    ("function producer(){return value => value;}", ["consume", "producer"]),
    ("class C { callback = value => value; }", ["consume"]),
], ids=["callback", "immediate-call", "array-member", "returned-arrow", "unsupported-js-field-arrow"])
def test_anonymous_contexts_never_donate_parameter_or_body_names(statement, expected):
    root, direct, items = _observe(PREFIX + statement + "\n")
    assert not root.has_error
    assert [f.name for f in direct] == expected
    assert _project(items) == _project(direct)
    if "callbacks" in statement:
        assert any(i.kind == "global" and i.name == "callbacks" for i in items)


@pytest.mark.parametrize("statement", [
    "const handler = value => value;",
    "let handler = (value) => value;",
    "var handler = () => 1;",
    "const handler = function(value){return value;};",
], ids=["bare-parameter", "parenthesized", "zero-argument", "native-function-expression"])
def test_existing_bound_callable_routes_keep_the_outer_name(statement):
    root, direct, items = _observe(PREFIX + statement + "\n")
    assert not root.has_error
    assert [(f.name, f.line_start) for f in direct] == [("consume", 1), ("handler", 2)]
    assert _project(items) == _project(direct)


def test_nested_named_declaration_inside_callback_is_retained():
    source = PREFIX + ('consume(value => {\n'
                       ' function nested(){return value;}\n'
                       ' return nested();\n});\n')
    root, direct, items = _observe(source)
    assert not root.has_error
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [
        ("consume", 1, 1), ("nested", 3, 3)]
    assert _project(items) == _project(direct)


@pytest.mark.parametrize("expression", ["value => 1", "(value) => 1", "() => 1"],
                         ids=["bare-parameter", "parenthesized-parameter", "zero-parameter"])
def test_parameter_layout_is_not_an_anonymous_declaration_name(expression):
    root, direct, items = _observe(PREFIX + "consume(" + expression + ");\n")
    assert not root.has_error
    assert [f.name for f in direct] == ["consume"]
    assert _project(items) == _project(direct)


def test_real_same_spelling_declaration_keeps_its_physical_identity():
    source = PREFIX + "function value(){return 1;}\nconsume(value => value);\n"
    root, direct, items = _observe(source)
    assert not root.has_error
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [
        ("consume", 1, 1), ("value", 2, 2)]
    assert _project(items) == _project(direct)


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)


def test_async_anonymous_arrow_has_no_declared_function_name():
    root, direct, items = _observe(PREFIX + "consume(async value => value);\n")
    arrow = next(n for n in _nodes(root) if n.type == "arrow_function")
    assert not root.has_error
    assert arrow.child_by_field_name("name") is None
    assert arrow.child_by_field_name("parameter").text == b"value"
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [("consume", 1, 1)]
    assert _project(items) == _project(direct)
