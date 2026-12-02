"""Actual endpoint key validation tolerates unrelated concurrent imports."""
import ast
import importlib
import inspect
from pathlib import Path
import sys
from threading import Event, Thread
from types import ModuleType
import uuid

import pytest

from core.audit import binary_endpoint_registry as registry
from core.audit import original_binary_input  # Enroll actual original definitions.


def _actual_endpoint():
    name = original_binary_input.__name__
    catalog = registry.PEERS[name]
    endpoint = next(iter(catalog[4]))
    return name, catalog, endpoint


def _invoke(kind):
    name, catalog, endpoint = _actual_endpoint()
    if kind == "checker":
        assert registry.binding_current(catalog, (endpoint,)) is True
    else:
        profiles = registry.get_original_endpoint(name, endpoint)
        assert profiles is catalog[4][endpoint]


@pytest.mark.parametrize("kind", ["checker", "accessor"])
def test_actual_endpoint_survives_import_during_key_validation(tmp_path, monkeypatch, kind):
    """Import after iteration starts, before its next key; no timing lottery."""
    function = registry.binding_current if kind == "checker" else registry.get_original_endpoint
    tree = ast.parse(Path(inspect.getsourcefile(registry)).read_text())
    definition = next(node for node in ast.walk(tree)
                      if isinstance(node, ast.FunctionDef) and node.name == function.__name__)
    loop = next(node for node in ast.walk(definition)
                if isinstance(node, ast.For)
                and ast.unparse(node.iter) in ("original_modules", "dict.copy(original_modules)"))
    body_line = loop.body[0].lineno
    module_name = "owned_endpoint_import_" + uuid.uuid4().hex
    (tmp_path / (module_name + ".py")).write_text("VALUE = 7\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    started, finished = Event(), Event()
    errors = []
    observed = []

    def importer():
        try:
            if not started.wait(10):
                raise AssertionError("original module-key validation was not observed")
            observed.append(importlib.import_module(module_name))
        except BaseException as error:
            errors.append(error)
        finally:
            finished.set()

    def trace(frame, event, value):
        if (frame.f_code is function.__code__ and event == "line"
                and frame.f_lineno == body_line and not started.is_set()):
            started.set()
            assert finished.wait(10), "owned import did not finish"
        return trace

    previous = sys.gettrace()
    worker = Thread(target=importer, name="owned-endpoint-import")
    worker.start()
    try:
        sys.settrace(trace)
        _invoke(kind)
    finally:
        sys.settrace(previous)
        started.set()
        worker.join(10)
        sys.modules.pop(module_name, None)
    assert not worker.is_alive()
    assert not errors
    assert len(observed) == 1 and type(observed[0]) is ModuleType
    assert observed[0].VALUE == 7
    assert finished.is_set()


@pytest.mark.parametrize("kind", ["checker", "accessor"])
@pytest.mark.parametrize("corruption", ["nonstring-key", "replaced-selected-module"])
def test_actual_endpoint_snapshot_keeps_refusals(kind, corruption):
    name, catalog, endpoint = _actual_endpoint()
    key = object() if corruption == "nonstring-key" else name
    original = sys.modules.get(key)
    sys.modules[key] = ModuleType("owned_replacement")
    try:
        if kind == "checker":
            assert registry.binding_current(catalog, (endpoint,)) is False
        else:
            with pytest.raises(ValueError, match="original_binary_endpoint_definition_changed"):
                registry.get_original_endpoint(name, endpoint)
    finally:
        if corruption == "nonstring-key":
            del sys.modules[key]
        else:
            sys.modules[key] = original
