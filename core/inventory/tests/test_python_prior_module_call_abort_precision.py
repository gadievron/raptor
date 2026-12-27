"""A whole-file abort witness must not erase a preceding explicit call."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import module_load_abort as detector
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor
from core.analysis.reachability import module_aborts_on_load


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(detector.__file__).resolve()
    assert actual == root / "core/inventory/module_load_abort.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_PY_PRIOR_ABORT_ROOT", "ANALYSIS_PY_PRIOR_ABORT_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial prior-abort diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _check_origin()


def _observations(source):
    # Source is parsed as data by the ORIGINAL producers, never imported or
    # executed. The marker adapter is exactly the named builder record shape;
    # the public consumer is an accessor, not a second reachability analyser.
    items = [item.to_dict() for item in PythonExtractor().extract("module.py", source)]
    graph = extract_call_graph_python(source).to_dict()
    assert items and graph is not None
    abort = detector.detect_module_load_abort("python", source)
    record = {"path": "module.py", "language": "python", "items": items,
              "call_graph": graph, "sha256": hashlib.sha256(source.encode()).hexdigest()}
    if abort is not None:
        record["module_aborts_on_load"] = {"line": abort.line, "summary": abort.summary}
    inventory = {"files": [record]}
    unchanged = copy.deepcopy(inventory)
    observed = module_aborts_on_load(inventory, "module.py")
    assert inventory == unchanged
    return abort, observed, graph


_LIVE = "def live(value=None):\n    return 1\n"
_RAISE = "raise RuntimeError('stop')\n"


def test_prior_module_call_cannot_authorise_whole_file_abort():
    source = _LIVE + "live()\n" + _RAISE
    abort, observed, graph = _observations(source)
    assert any(call["chain"] == ["live"] and call["line"] == 3
               and call.get("caller") is None for call in graph["calls"])
    assert abort is None
    assert observed is None


@pytest.mark.parametrize("prefix", [
    _LIVE + "def wrapper():\n    live()\nwrapper()\n",
    _LIVE + "def holder(value=live()):\n    return value\n",
    _LIVE + "@live\ndef holder():\n    return 2\n",
    _LIVE + "class Holder:\n    value = live()\n",
    _LIVE + "callback = lambda value=live(): value\n",
    _LIVE + "if True:\n    live()\n",
], ids=["wrapper-call", "default-call", "bare-decorator", "class-body-call",
        "lambda-default-call", "nested-module-call"])
def test_prior_eager_call_shapes_decline_the_whole_file_marker(prefix):
    abort, observed, _graph = _observations(prefix + _RAISE)
    assert abort is None
    assert observed is None


@pytest.mark.parametrize("source, expected_line", [
    (_RAISE + _LIVE, 1),
    ("def live():\n    missing()\n" + _RAISE, 3),
    ("callback = lambda: missing()\n" + _LIVE + _RAISE, 4),
    ("async def live():\n    await missing()\n" + _RAISE, 3),
    ("import os\n" + _RAISE + _LIVE, 2),
], ids=["raise-first", "deferred-function-body", "deferred-lambda-body",
        "deferred-async-body", "legacy-import-prefix"])
def test_original_unconditional_raise_and_deferred_bodies_keep_the_marker(source, expected_line):
    abort, observed, _graph = _observations(source)
    assert abort is not None
    assert (abort.line, abort.summary) == (expected_line, "raise RuntimeError")
    assert observed == {"line": expected_line, "summary": "raise RuntimeError"}


def test_caught_raise_remains_no_signal():
    source = "try:\n    raise RuntimeError('caught')\nexcept RuntimeError:\n    pass\n" + _LIVE
    abort, observed, _graph = _observations(source)
    assert abort is None
    assert observed is None


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    monkeypatch.delenv("ANALYSIS_PY_PRIOR_ABORT_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_PY_PRIOR_ABORT_SHA256", raising=False)
    _check_origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(("ANALYSIS_PY_PRIOR_ABORT_ROOT", "ANALYSIS_PY_PRIOR_ABORT_SHA256"), pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial prior-abort"):
        _check_origin()


def test_bare_class_decorator_is_applied_before_later_abort():
    source = ("def live(cls):\n    return cls\n"
              "@live\nclass Holder:\n    pass\n" + _RAISE)
    abort, observed, graph = _observations(source)
    assert graph is not None
    assert abort is None
    assert observed is None
