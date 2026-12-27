"""Original Python source facts and route models; frameworks never import/run."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import route_models as subject
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, digest=None):
    assert Path(subject.__file__).resolve() == SRC / "core/analysis/route_models.py"
    if root is not None or digest is not None:
        assert root is not None and digest is not None, "partial method-slot origin pins"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(Path(subject.__file__).read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _real_original_origin():
    _origin(os.getenv("ANALYSIS_METHOD_SLOT_ROOT"), os.getenv("ANALYSIS_METHOD_SLOT_SHA"))


def _observe(call, framework="flask", extra="", foreign=False):
    if framework == "flask":
        imports = "from owned import Flask" if foreign else "from flask import Flask"
        factory = "Flask"
    else:
        imports = "from owned import FastAPI" if foreign else "from fastapi import FastAPI"
        factory = "FastAPI"
    constructor = factory + ("(__name__)" if framework == "flask" else "()")
    source = (imports + "\napp = " + constructor + "\nENDPOINT = 'owned'\n"
              "def handler():\n    return 'owned'\n"
              "def other():\n    return 'other'\n" + extra + "\n" + call + "\n")
    graph = extract_call_graph_python(source)
    items = PythonExtractor().extract("routes.py", source)
    record = {"path": "routes.py", "language": "python", "items": [i.to_dict() for i in items],
              "call_graph": graph.to_dict()}
    model = subject.build_route_models({"files": [record]})
    restored = subject.RouteModels.from_dict(model.to_dict())
    return graph, items, model, restored


def test_endpoint_label_cannot_displace_flask_view_function_slot():
    graph, items, model, restored = _observe('app.add_url_rule("/safe", ENDPOINT, handler)')
    call = next(s for s in graph.string_ref_calls if s.chain == ["app", "add_url_rule"])
    routes = model.routes_for_file("routes.py")
    assert call.args.arg_count == 3
    assert (1, ["ENDPOINT"]) in call.args.ref_args and (2, ["handler"]) in call.args.ref_args
    assert graph.constructed_objects["app"].chain == ["Flask"]
    assert any(i.name == "handler" and i.line_start == 4 for i in items)
    assert len(routes) == 1
    assert (routes[0].framework, routes[0].route_pattern, routes[0].handler) == (
        subject.FRAMEWORK_FLASK, "/safe", "routes.py::handler@4")
    assert model.unresolved == ()
    assert restored.to_dict() == model.to_dict()


@pytest.mark.parametrize("call", [
    'app.add_url_rule("/safe", ENDPOINT, handler)',
    'app.add_url_rule("/safe", "owned", handler)',
    'app.add_url_rule("/safe", None, handler)',
    'app.add_url_rule("/safe", ENDPOINT, view_func=handler)',
    'app.add_url_rule("/safe", view_func=handler, endpoint=ENDPOINT)',
], ids=["label-ref", "label-literal", "label-none", "keyword-with-label", "keyword-view"])
def test_flask_exact_positional_and_keyword_handler_neighbors(call):
    graph, items, model, restored = _observe(call)
    assert any(s.chain == ["app", "add_url_rule"] for s in graph.string_ref_calls)
    assert any(i.name == "handler" for i in items)
    assert len(model.routes) == 1 and model.routes[0].handler == "routes.py::handler@4"
    assert model.unresolved == () and restored.to_dict() == model.to_dict()


@pytest.mark.parametrize("call", [
    'app.add_api_route("/safe", handler)',
    'app.add_api_route("/safe", endpoint=handler)',
], ids=["positional-one", "keyword"])
def test_fastapi_endpoint_callable_is_slot_one(call):
    _, _, model, restored = _observe(call, framework="fastapi")
    assert len(model.routes) == 1 and model.routes[0].framework == subject.FRAMEWORK_FASTAPI
    assert model.routes[0].handler == "routes.py::handler@4"
    assert model.unresolved == () and restored.to_dict() == model.to_dict()


@pytest.mark.parametrize("framework,call", [
    ("flask", 'app.add_url_rule("/safe", ENDPOINT, handlers[0], defaults=handler)'),
    ("flask", 'app.add_url_rule("/safe", ENDPOINT, view_func=handlers[0], name=handler)'),
    ("flask", 'app.add_url_rule("/safe", ENDPOINT)'),
    ("fastapi", 'app.add_api_route("/safe", handlers[0], name=handler)'),
], ids=["dynamic-positional", "dynamic-keyword", "missing-view", "fastapi-dynamic"])
def test_unknown_or_absent_handler_never_borrows_a_later_reference(framework, call):
    graph, items, model, restored = _observe(call, framework, extra="handlers = [handler]")
    assert graph.string_ref_calls and any(i.name == "handler" for i in items)
    assert model.routes == ()
    assert [u.reason for u in model.unresolved] == ["handler_unresolved"]
    assert restored.to_dict() == model.to_dict()


@pytest.mark.parametrize("framework,call", [
    ("flask", 'app.add_url_rule("/safe", ENDPOINT, handler, view_func=other)'),
    ("fastapi", 'app.add_api_route("/safe", handler, endpoint=other)'),
], ids=["flask", "fastapi"])
def test_known_conflicting_handler_bindings_do_not_choose_one(framework, call):
    _, _, model, restored = _observe(call, framework)
    assert model.routes == ()
    assert [u.reason for u in model.unresolved] == ["handler_unresolved"]
    assert restored.to_dict() == model.to_dict()


def test_positional_class_view_does_not_borrow_endpoint_label_factory():
    extra = ("from flask.views import MethodView\n"
             "def make_label():\n    return 'owned'\n"
             "class ItemView(MethodView):\n    def get(self):\n        return 'owned'\n")
    graph, _, model, restored = _observe(
        'app.add_url_rule("/safe", make_label(), ItemView.as_view("owned"))', extra=extra)
    call = next(s for s in graph.string_ref_calls if s.chain == ["app", "add_url_rule"])
    assert (1, ["make_label"]) in call.args.call_ref_args
    assert (2, ["ItemView", "as_view"]) in call.args.call_ref_args
    assert len(model.routes) == 1 and model.routes[0].handler_kind == "class"
    assert model.unresolved == () and restored.to_dict() == model.to_dict()


@pytest.mark.parametrize("framework,call", [
    ("flask", 'app.add_url_rule("/safe", ENDPOINT, handler)'),
    ("fastapi", 'app.add_api_route("/safe", handler)'),
], ids=["foreign-flask", "foreign-fastapi"])
def test_foreign_constructor_names_are_not_framework_owner_proof(framework, call):
    graph, _, model, restored = _observe(call, framework, foreign=True)
    assert graph.constructed_objects["app"].chain in (["Flask"], ["FastAPI"])
    assert model.routes == ()
    assert restored.to_dict() == model.to_dict()


def test_all_keyword_pattern_retains_original_producer_boundary():
    graph, _, model, restored = _observe('app.add_url_rule(rule="/safe", view_func=handler)')
    assert graph.string_ref_calls == []
    assert any(c.chain == ["app", "add_url_rule"] for c in graph.calls)
    assert model.routes == () and model.unresolved == ()
    assert restored.to_dict() == model.to_dict()


def test_ordinary_origin_without_diagnostic_pins():
    _origin()


@pytest.mark.parametrize("root,digest", [(str(SRC), None), (None, "0")], ids=["root-only", "digest-only"])
def test_partial_origin_pins_refuse(root, digest):
    with pytest.raises(AssertionError, match="partial method-slot origin pins"):
        _origin(root, digest)
