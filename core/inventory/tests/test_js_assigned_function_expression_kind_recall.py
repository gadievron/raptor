"""Native assigned function-expression inventory; no JavaScript executes."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
import core.inventory.extractors as module
from core.inventory.extractors import FunctionInfo, TreeSitterExtractor, extract_items

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/extractors.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_JS_ASSIGNED_ROOT"), os.getenv("ANALYSIS_JS_ASSIGNED_SHA"))


def _observe(source):
    cache = {}
    items = extract_items("src/app.js", "javascript", source, _tree_cache=cache)
    tree = cache["tree"]
    direct = TreeSitterExtractor("javascript").extract("src/app.js", source, _tree=tree)
    return tree.root_node, direct, items


def _nodes(root):
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.children))


def _project(items):
    return [item.to_dict() for item in items if item.kind == "function"]


def test_native_assigned_expression_is_inventory_function():
    source = ('function existing(){ return "kept"; }\n'
              'const handler = function(value) {\n'
              '  return value;\n'
              '};\nhandler("owned");\n')
    root, direct, items = _observe(source)
    declaration = next(n for n in _nodes(root) if n.type == "variable_declarator")
    assert not root.has_error
    assert declaration.child_by_field_name("name").text == b"handler"
    assert declaration.child_by_field_name("value").type == "function_expression"
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [
        ("existing", 1, 1), ("handler", 2, 4)]
    handler = direct[1]
    assert handler.signature == "handler = function(value)"
    assert handler.metadata.parameters == [("value", None)]
    assert handler.metadata.class_name is None
    assert handler.metadata.visibility is None
    assert _project(items) == _project(direct)
    assert [(i.name, i.line_start, i.line_end)
            for i in items if i.kind == "global"] == [("handler@2", 2, 4)]
    assert FunctionInfo.from_dict(handler.to_dict()).to_dict() == handler.to_dict()


@pytest.mark.parametrize("declaration", [
    "const handler = function(value){return value;};",
    "let handler = function(value){return value;};",
    "var handler = function(value){return value;};",
    "const handler = function internal(value){return value;};",
    "const handler = async function(value){return value;};",
], ids=["const", "let", "var", "named", "async"])
def test_supported_assignment_names_and_parameters(declaration):
    root, direct, items = _observe("function existing(){}\n" + declaration + "\n")
    assert not root.has_error
    assert [(f.name, f.line_start) for f in direct] == [("existing", 1), ("handler", 2)]
    assert direct[1].metadata.parameters == [("value", None)]
    assert _project(items) == _project(direct)


def test_exported_outer_binding_and_nested_declaration():
    source = ('function existing(){}\nexport const handler = function internal(value){\n'
              ' function nested(){return value;}\n return nested();\n};\n')
    root, direct, items = _observe(source)
    assert not root.has_error
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [
        ("existing", 1, 1), ("handler", 2, 5), ("nested", 3, 3)]
    assert direct[1].metadata.visibility == "exported"
    assert _project(items) == _project(direct)


@pytest.mark.parametrize("statement", [
    'const {handler} = function(value){return value;};',
    'const [handler] = function(value){return value;};',
    'const handler = factory();',
    'let handler; handler = function(value){return value;};',
    'invoke(function internal(value){return value;});',
    'const handler = function*(value){yield value;};',
], ids=["object-pattern", "array-pattern", "factory", "reassignment", "callback", "generator"])
def test_unadmitted_forms_do_not_mint_assigned_functions(statement):
    root, direct, items = _observe("function existing(){}\n" + statement + "\n")
    assert not root.has_error
    assert [f.name for f in direct] == ["existing"]
    assert _project(items) == _project(direct)


def test_ordinary_arrow_declaration_and_multiple_bindings_preserved():
    source = ('function existing(){}\nconst arrow = (value)=>value;\n'
              'const first=function(){}, second=function(){};\n')
    root, direct, items = _observe(source)
    assert not root.has_error
    assert [(f.name, f.line_start) for f in direct] == [
        ("existing", 1), ("arrow", 2), ("first", 3), ("second", 3)]
    assert _project(items) == _project(direct)


def test_assigned_signature_remains_bounded():
    parameters = ",".join("parameter" + str(i) for i in range(40))
    root, direct, items = _observe("function existing(){}\nconst handler=function(" + parameters + "){return 1;};\n")
    assert not root.has_error
    handler = next(f for f in direct if f.name == "handler")
    assert handler.signature.startswith("handler=function(parameter0,")
    assert len(handler.signature) <= 200
    assert len(handler.metadata.parameters) == 40
    assert (handler.line_start, handler.line_end) == (2, 2)
    assert _project(items) == _project(direct)


def test_plain_environment_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)],
                         ids=["root-only", "sha-only"])
def test_partial_diagnostic_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
