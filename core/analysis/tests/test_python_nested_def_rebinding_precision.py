"""Original module-local graph binding identity; source is never executed."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import python_module_callgraph as original

_PINS = ("ANALYSIS_NESTED_DEF_ROOT", "ANALYSIS_NESTED_DEF_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/python_module_callgraph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial nested-def pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


_CASES = [('assignment', "def outer(replacement):\n    def helper(value):\n        return value\n    helper = replacement\n    return helper('x')\n", (2,), False), ('annotated-assignment', "def outer(replacement):\n    def helper(value):\n        return value\n    helper: object = replacement\n    return helper('x')\n", (2,), False), ('walrus', "def outer(replacement):\n    def helper(value):\n        return value\n    if (helper := replacement):\n        return helper('x')\n", (2,), False), ('for-target', "def outer(callbacks):\n    def helper(value):\n        return value\n    for helper in callbacks:\n        helper('x')\n", (2,), False), ('executing-default-header', "def outer(replacement):\n    def helper(value):\n        return value\n    def other(value=(helper := replacement)):\n        return value\n    return helper('x')\n", (2,), False), ('class-binding', "def outer():\n    def helper(value):\n        return value\n    class helper:\n        pass\n    return helper('x')\n", (2,), False), ('scopewide-later-assignment', "def outer(replacement):\n    def helper(value):\n        return value\n    helper('x')\n    helper = replacement\n    return None\n", (2,), False), ('untouched-nested-def', "def outer():\n    def helper(value):\n        return value\n    return helper('x')\n", (2,), True), ('deferred-other-function-body', "def outer(replacement):\n    def helper(value):\n        return value\n    def other():\n        helper = replacement\n        return helper\n    return helper('x')\n", (2,), True), ('conditional-definition-variants', "def outer(flag):\n    if flag:\n        def helper(value):\n            return value\n    else:\n        def helper(value):\n            return value + value\n    return helper('x')\n", (3, 6), True), ('assigned-lambda-existing-contract', "def outer():\n    helper = lambda value: value\n    return helper('x')\n", (2,), True)]


@pytest.mark.parametrize("via_path", [False, True], ids=["source", "path"])
@pytest.mark.parametrize("label,source,lines,reachable", _CASES, ids=[row[0] for row in _CASES])
def test_nested_definition_identity_requires_no_competing_binding(tmp_path, via_path, label, source, lines, reachable):
    argument = source
    if via_path:
        argument = tmp_path / "owned.py"
        argument.write_text(source, encoding="utf-8")
    graph = original.build_python_module_callgraph(argument)
    assert graph is not None
    caller = graph.find("outer")
    variants = graph.find_all("outer.helper")
    outgoing = tuple(graph.successors(caller))
    # Compute all public observations before asserting the precision outcome.
    observations = tuple(graph.function_asts("outer.helper"))
    assert caller is not None and (caller.name, caller.lineno) == ("outer", 1)
    assert tuple(node.lineno for node in variants) == lines
    assert all(node.name == "outer.helper" and not node.is_method for node in variants)
    assert all(node in tuple(graph.nodes()) for node in variants)
    assert len(observations) == len(variants)
    assert tuple(getattr(node, "lineno", None) for node in observations) == lines
    assert graph.find("outer.helper") == variants[-1]
    assert graph.function_ast("outer.helper") is observations[-1]
    assert set(outgoing) == (set(variants) if reachable else set())
    if via_path:
        assert graph.file_path == str(argument) and argument.read_text(encoding="utf-8") == source
    else:
        assert graph.file_path == "<string>"


def test_ordinary_environment_needs_no_optional_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")], ids=["root-only", "sha-only", "empty-root", "empty-sha"])
def test_partial_optional_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial nested-def"):
        _origin()


def test_complete_actual_pins_are_accepted(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest())
    _origin()


def test_complete_wrong_sha_refuses(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
