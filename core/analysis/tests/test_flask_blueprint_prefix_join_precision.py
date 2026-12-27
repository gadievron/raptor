"""Intrinsic Blueprint rules use Flask's boundary join, not concatenation."""
from copy import deepcopy
import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import package_callgraph, route_models
from core.inventory import call_graph, extractors

_MODULES = (
    (route_models, "core/analysis/route_models.py"),
    (package_callgraph, "core/analysis/package_callgraph.py"),
    (call_graph, "core/inventory/call_graph.py"),
    (extractors, "core/inventory/extractors.py"),
)
_PINS = ("ANALYSIS_BLUEPRINT_JOIN_ROOT", "ANALYSIS_BLUEPRINT_JOIN_ROUTE_SHA256",
         "ANALYSIS_BLUEPRINT_JOIN_PACKAGE_SHA256", "ANALYSIS_BLUEPRINT_JOIN_CALLS_SHA256",
         "ANALYSIS_BLUEPRINT_JOIN_EXTRACTOR_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(module.__file__).resolve() for module, _ in _MODULES]
    assert actual == [root / relative for _, relative in _MODULES]
    values = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in values):
        assert all(values), "partial Blueprint join diagnostic pins"
        assert Path(values[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in actual] == list(values[1:])


@pytest.fixture(autouse=True)
def _actual_modules():
    _origin()


def _observe(prefix, rule, *, style="decorator", framework="flask", dynamic=False):
    if framework == "flask":
        lines = ["from flask import Blueprint",
                 "bp = Blueprint('routes', __name__, url_prefix=" + repr(prefix) + ")"]
        variable, decorator, registrar, handler_kw = "bp", "route", "add_url_rule", "view_func"
    else:
        lines = ["from fastapi import APIRouter", "router = APIRouter(prefix=" + repr(prefix) + ")"]
        variable, decorator, registrar, handler_kw = "router", "get", "add_api_route", "endpoint"
    if dynamic:
        lines.extend(["def choose_rule():", "    return '/computed'", "PATH = choose_rule()"])
    argument = "PATH" if dynamic else repr(rule)
    if style == "decorator":
        lines.append("@" + variable + "." + decorator + "(" + argument + ")")
    lines.extend(["def handler():", "    return 'ok'"])
    if style == "method":
        lines.append(variable + "." + registrar + "(" + argument + ", " + handler_kw + "=handler)")
    source = "\n".join(lines) + "\n"
    items = [item.to_dict() for item in extractors.PythonExtractor().extract("app.py", source)]
    facts = call_graph.extract_call_graph_python(source)
    inventory = {"files": [{"path": "app.py", "language": "python", "items": items,
                             "call_graph": facts.to_dict()}]}
    original = deepcopy(inventory)
    graph = package_callgraph.build_package_callgraph(inventory)
    models = route_models.build_route_models(inventory, graph)
    document = models.to_dict()
    return inventory, original, graph, models, document


def _expect_rule(observed, expected, style, framework):
    inventory, original, graph, models, document = observed
    # Every real producer/model/serialization API has run before assertions.
    route, = models.all_routes()
    assert route.route_pattern == expected
    assert route.framework == framework
    assert route.style == (route_models.STYLE_DECORATOR if style == "decorator"
                           else route_models.STYLE_METHOD_CALL)
    assert route.file_path == "app.py" and route.line > 0
    assert route.handler.startswith("app.py::handler@")
    assert any(node.name == "handler" and node.file_path == "app.py" for node in graph.nodes)
    assert models.routes_for_file("app.py") == (route,)
    assert not models.unresolved_routes()
    assert not models.caps_hit
    assert document["routes"][0]["route_pattern"] == expected
    assert document["doctrine"] == route_models.DOCTRINE
    assert inventory == original


@pytest.mark.parametrize("style,prefix,rule,expected", [
    ("decorator", "/api/", "/x", "/api/x"),
    ("method", "/api/", "/x", "/api/x"),
    ("decorator", "/api", "x", "/api/x"),
    ("method", "/api", "x", "/api/x"),
    ("decorator", "/api///", "///x", "/api/x"),
    ("method", "/api///", "///x", "/api/x"),
    ("decorator", "/", "/x", "/x"),
    ("method", "/", "/x", "/x"),
    ("decorator", "/api//v1/", "/x//y/", "/api//v1/x//y/"),
    ("method", "/api//v1/", "/x//y/", "/api//v1/x//y/"),
    ("decorator", "/api", "/x", "/api/x"),
    ("method", "/api", "/x", "/api/x"),
], ids=["decorator-trailing-prefix", "method-trailing-prefix", "decorator-missing-boundary",
        "method-missing-boundary", "decorator-repeated-boundary", "method-repeated-boundary",
        "decorator-root-prefix", "method-root-prefix", "decorator-internal-slashes",
        "method-internal-slashes", "decorator-ordinary", "method-ordinary"])
def test_blueprint_intrinsic_rule_uses_flask_prefix_boundary(style, prefix, rule, expected):
    observed = _observe(prefix, rule, style=style)
    _expect_rule(observed, expected, style, route_models.FRAMEWORK_FLASK)


@pytest.mark.parametrize("style,prefix,rule,expected", [
    ("decorator", "/api/", "", "/api/"),
    ("method", "/api/", "", "/api/"),
    ("decorator", "/api", "", "/api"),
    ("method", "/api", "", "/api"),
    ("decorator", "", "/x", "/x"),
    ("method", "", "/x", "/x"),
], ids=["decorator-empty-rule-trailing", "method-empty-rule-trailing", "decorator-empty-rule",
        "method-empty-rule", "decorator-empty-prefix", "method-empty-prefix"])
def test_empty_rule_and_empty_prefix_keep_the_original_view(style, prefix, rule, expected):
    observed = _observe(prefix, rule, style=style)
    _expect_rule(observed, expected, style, route_models.FRAMEWORK_FLASK)


@pytest.mark.parametrize("style,rule,expected", [
    ("decorator", "//x", "/api//x"),
    ("method", "//x", "/api//x"),
    ("decorator", "/x//y", "/api/x//y"),
    ("method", "/x//y", "/api/x//y"),
    ("decorator", "", "/api"),
    ("method", "", "/api"),
], ids=["decorator-leading-double", "method-leading-double", "decorator-internal-double",
        "method-internal-double", "decorator-empty-rule", "method-empty-rule"])
def test_fastapi_concatenation_remains_distinct(style, rule, expected):
    observed = _observe("/api", rule, style=style, framework="fastapi")
    _expect_rule(observed, expected, style, route_models.FRAMEWORK_FASTAPI)


def test_path_parameter_and_registration_owner_survive_boundary_join():
    observed = _observe("/api/", "/item/<int:item_id>")
    _expect_rule(observed, "/api/item/<int:item_id>", "decorator", route_models.FRAMEWORK_FLASK)
    route, = observed[3].routes
    assert [(parameter.name, parameter.source, parameter.attacker_controlled)
            for parameter in route.params] == [("item_id", "path", True)]


def test_computed_pattern_remains_unknown_without_literal_inference():
    inventory, original, _, models, document = _observe("/api/", None, dynamic=True)
    assert models.routes == () and document["routes"] == []
    assert any(marker.reason == route_models.REASON_DYNAMIC_PATTERN for marker in models.unresolved)
    assert inventory == original


def test_origin_ordinary_unpinned_mode(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("values", [
    ("/tmp/unused", None, None, None, None),
    (None, "0" * 64, None, None, None),
    ("/tmp/unused", "0" * 64, "0" * 64, "0" * 64, None),
    ("", "0" * 64, "0" * 64, "0" * 64, "0" * 64),
])
def test_origin_partial_or_empty_pins_are_refused(monkeypatch, values):
    for key, value in zip(_PINS, values):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial"):
        _origin()


def _valid_pins(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    for key, (module, _) in zip(_PINS[1:], _MODULES):
        monkeypatch.setenv(key, hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest())


def test_origin_complete_actual_pins_are_accepted(monkeypatch):
    _valid_pins(monkeypatch)
    _origin()


def test_origin_complete_wrong_hash_is_refused(monkeypatch):
    _valid_pins(monkeypatch)
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
