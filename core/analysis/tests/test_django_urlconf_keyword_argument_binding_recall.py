"""Original source facts and route API; no web framework is imported or run."""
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
        assert root is not None and digest is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(Path(subject.__file__).read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _source_origin():
    _origin(os.getenv("ANALYSIS_DJANGO_KEYWORD_ROOT"), os.getenv("ANALYSIS_DJANGO_KEYWORD_SHA"))


def _observe(call, imports="from django.urls import path", extra=""):
    source = (imports + "\n"
              "def handler(request):\n    return 'owned'\n"
              + extra + "\nurlpatterns = [" + call + "]\n")
    graph = extract_call_graph_python(source)
    items = PythonExtractor().extract("urls.py", source)
    record = {"path": "urls.py", "language": "python", "items": [item.to_dict() for item in items],
              "call_graph": graph.to_dict()}
    model = subject.build_route_models({"files": [record]})
    restored = subject.RouteModels.from_dict(model.to_dict())
    return graph, items, model, restored


def test_keyword_view_keeps_the_real_handler_route():
    graph, items, model, restored = _observe('path("safe/", view=handler)')
    call = next(site for site in graph.string_ref_calls if site.chain == ["path"])
    routes = model.routes_for_file("urls.py")
    assert call.args.kw_refs["view"] == ["handler"]
    assert any(item.name == "handler" for item in items)
    assert len(routes) == 1
    assert routes[0].route_pattern == "safe/"
    assert routes[0].handler == "urls.py::handler@2"
    assert routes[0].framework == subject.FRAMEWORK_DJANGO
    assert model.unresolved == ()
    assert restored.to_dict() == model.to_dict()


@pytest.mark.parametrize("call,imports,pattern", [
    ('path(route="safe/", view=handler)', 'from django.urls import path', 'safe/'),
    ('path(view=handler, route="safe/")', 'from django.urls import path', 'safe/'),
    ('re_path(route="^safe/$", view=handler)', 'from django.urls import re_path', '^safe/$'),
    ('url(regex="^safe/$", view=handler)', 'from django.conf.urls import url', '^safe/$'),
    ('route(route="safe/", view=handler)', 'from django.urls import path as route', 'safe/'),
], ids=["all-keyword", "reordered", "regex-route", "legacy-regex", "callee-alias"])
def test_registered_keyword_slots_keep_import_proof(call, imports, pattern):
    graph, items, model, restored = _observe(call, imports)
    # V2 assumed an all-keyword registration fact the original producer omits.
    # Keep every source vector/ID, and assert the actual channel boundary.
    assert graph.string_ref_calls == []
    assert any(site.chain == [call.partition("(")[0]] for site in graph.calls)
    assert any(item.name == "handler" for item in items)
    assert model.routes == () and model.unresolved == ()
    assert restored.to_dict() == model.to_dict()


def test_positional_registration_is_unchanged():
    _, _, model, restored = _observe('path("safe/", handler)')
    assert len(model.routes) == 1
    assert model.routes[0].handler == "urls.py::handler@2"
    assert model.routes[0].route_pattern == "safe/"
    assert restored.to_dict() == model.to_dict()


def test_keyword_include_stays_an_explicit_unresolved_mount():
    graph, items, model, restored = _observe('path(route="nested/", view=include("other.urls"))',
                              'from django.urls import path, include')
    # Neither outer all-keyword call nor the string-only include has a
    # StringRefCall; a missing producer fact cannot mint an unresolved mount.
    assert graph.string_ref_calls == []
    assert any(site.chain == ["path"] for site in graph.calls)
    assert any(site.chain == ["include"] for site in graph.calls)
    assert any(item.name == "handler" for item in items)
    assert model.routes == () and model.unresolved == ()
    assert restored.to_dict() == model.to_dict()


def test_keyword_class_view_keeps_existing_class_view_contract():
    graph, items, model, restored = _observe('path(route="item/", view=ItemView.as_view())',
        'from django.urls import path\nfrom django.views import View',
        'class ItemView(View):\n    def get(self, request):\n        return "owned"\n')
    assert graph.string_ref_calls == []
    assert any(site.chain == ["path"] for site in graph.calls)
    assert any(site.chain == ["ItemView", "as_view"] for site in graph.calls)
    assert any(item.name == "get" for item in items)
    assert model.routes == () and model.unresolved == ()
    assert restored.to_dict() == model.to_dict()


def test_dynamic_keyword_pattern_is_not_guessed():
    graph, items, model, restored = _observe('path(route=prefix + "safe/", view=handler)', extra='prefix = "owned/"')
    assert graph.string_ref_calls == []
    assert any(site.chain == ["path"] for site in graph.calls)
    assert any(item.name == "handler" for item in items)
    assert model.routes == () and model.unresolved == ()
    assert restored.to_dict() == model.to_dict()


def test_dynamic_view_cannot_borrow_a_later_name_argument():
    _, _, model, _ = _observe('path("safe/", handlers[0], None, handler)', extra='handlers = [handler]')
    assert model.routes == ()
    assert [mark.reason for mark in model.unresolved] == [subject.REASON_HANDLER_UNRESOLVED]


def test_unknown_keyword_view_does_not_resolve_to_another_slot():
    _, _, model, _ = _observe('path("safe/", view=missing, name="owned")')
    assert model.routes == ()
    assert [mark.reason for mark in model.unresolved] == [subject.REASON_HANDLER_UNRESOLVED]


def test_unimported_lookalike_is_not_a_django_registration():
    _, _, model, _ = _observe('path(route="safe/", view=handler)', imports='def path(route, view): return (route, view)')
    assert model.routes == ()


def test_ordinary_origin():
    _origin()


@pytest.mark.parametrize("pins", [(str(SRC), None), (None, "0")], ids=["root-only", "digest-only"])
def test_partial_pins_refuse(pins):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(*pins)


@pytest.mark.parametrize("call,imports", [
    ('path("safe/", route="other/", view=handler)', 'from django.urls import path'),
    ('re_path("^safe/$", route="^other/$", view=handler)', 'from django.urls import re_path'),
    ('url("^safe/$", regex="^other/$", view=handler)', 'from django.conf.urls import url'),
], ids=["path", "re-path", "legacy-url"])
def test_conflicting_known_pattern_bindings_do_not_choose_a_registration(call, imports):
    _, _, model, _ = _observe(call, imports)
    assert model.routes == ()
    assert [mark.reason for mark in model.unresolved] == [subject.REASON_DYNAMIC_PATTERN]


def test_conflicting_known_view_bindings_do_not_choose_a_handler():
    _, _, model, _ = _observe('path("safe/", handler, view=alternate)',
                              extra='def alternate(request):\n    return "other"\n')
    assert model.routes == ()
    assert [mark.reason for mark in model.unresolved] == [subject.REASON_HANDLER_UNRESOLVED]


def test_dynamic_keyword_view_remains_an_explicit_unknown():
    graph, items, model, restored = _observe('path(route="safe/", view=handlers[0])', extra='handlers = [handler]')
    assert graph.string_ref_calls == []
    assert any(site.chain == ["path"] for site in graph.calls)
    assert any(item.name == "handler" for item in items)
    assert model.routes == () and model.unresolved == ()
    assert restored.to_dict() == model.to_dict()
