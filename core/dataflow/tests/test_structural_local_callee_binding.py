"""A locally assigned bare name cannot prove an unrelated module callee."""

import functools
import hashlib
import os
from pathlib import Path

import pytest

from core.dataflow import structural_validator as validator
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_LOCAL_BINDING_EXPECTED_ROOT", "ANALYSIS_LOCAL_BINDING_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(validator.__file__).resolve()
    assert actual == root / "core/dataflow/structural_validator.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty local-binding diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _private_memos():
    _origin()
    names = ("_extract_functions_cached", "_python_default_call_owners",
             "_python_deferred_call_owners", "_python_parameter_call_owners",
             "_python_local_call_owners")
    replacements = {}
    for name in names:
        original = getattr(validator, name, None)
        if original is not None:
            replacements[name] = functools.lru_cache(**original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(validator, replacements):
        yield


def _line(source, marker):
    rows = [at for at, text in enumerate(source.splitlines(), 1) if marker in text]
    assert len(rows) == 1
    return rows[0]


def _case(parameters, asynchronous="", body="sink_side(value)"):
    return ("def sink_side(value):\n    return value  # sink\n"
            + asynchronous + f"def outer({parameters}):\n"
            + "    value = input()  # source\n"
            + f"    {body}  # observed\n")


def _validate(tmp_path, source, *, caller="outer", target="sink_side", observed=True):
    (tmp_path / "sample.py").write_text(source, encoding="utf-8")
    if observed:
        graph = validator._extract_graph(source, "python")
        assert graph is not None
        matches = [call for call in graph.calls
                   if call.line == _line(source, "# observed")
                   and call.chain == [target]]
        assert matches and all(call.caller == caller for call in matches)
    result = validator.validate_structurally({
        "source": {"file": "sample.py", "line": _line(source, "# source")},
        "sink": {"file": "sample.py", "line": _line(source, "# sink")},
    }, tmp_path, language="python")
    assert len(result.evidence) == 2
    assert all(row["file"] == "sample.py" and row["exists"] for row in result.evidence)
    assert result.evidence[0]["line"] == _line(source, "# source")
    assert result.evidence[1]["line"] == _line(source, "# sink")
    return result


def _unknown(result):
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None
    assert not result.refuted


@pytest.mark.parametrize("asynchronous", ["", "async "], ids=["sync", "async"])
@pytest.mark.parametrize("binding", [
    "sink_side = replacement", "sink_side: object = replacement",
    "sink_side: object", "sink_side, other = replacement, None",
    "if value:\n        sink_side = replacement", "del sink_side",
    "(sink_side := replacement)",
], ids=["assign", "annassign", "annotation", "unpack", "conditional", "delete", "namedexpr"])
def test_local_binding_cannot_prove_module_target(tmp_path, binding, asynchronous):
    source = ("def sink_side(value):\n    return value  # sink\n"
              + asynchronous + "def outer(replacement):\n"
              "    value = input()  # source\n    " + binding + "\n"
              "    sink_side(value)  # observed\n")
    _unknown(_validate(tmp_path, source))


@pytest.mark.parametrize("neighbor", [
    "", "    other = replacement\n",
    "    def sibling():\n        sink_side = replacement\n",
    "    lazy = lambda: (sink_side := replacement)\n",
    "    values = [sink_side for sink_side in ()]\n",
    "    replacement.sink_side = None\n",
], ids=["module-positive", "other-name", "nested-body", "lambda-body", "comprehension-target", "attribute"])
def test_independent_scopes_and_nonbinding_attributes_keep_module_positive(tmp_path, neighbor):
    source = ("def sink_side(value):\n    return value  # sink\n"
              "def outer(replacement):\n    value = input()  # source\n"
              + neighbor + "    sink_side(value)  # observed\n")
    result = _validate(tmp_path, source)
    assert result.evidence[0]["call_link_to_next"] is True
    assert not result.refuted


def test_exact_nested_named_definition_remains_a_positive(tmp_path):
    source = ("def outer(replacement):\n"
              "    def sink_side(value):\n        return value  # sink\n"
              "    value = input()  # source\n    sink_side(value)  # observed\n")
    assert _validate(tmp_path, source).evidence[0]["call_link_to_next"] is True


def test_same_body_flow_remains_positive_despite_unrelated_assignment(tmp_path):
    source = ("def outer(replacement):\n    value = input()  # source\n"
              "    sink_side = replacement\n    return value  # sink\n")
    result = _validate(tmp_path, source, target="outer", observed=False)
    assert result.evidence[0]["call_link_to_next"] is True


def test_nested_header_named_expression_still_binds_enclosing_frame(tmp_path):
    source = ("def sink_side(value):\n    return value  # sink\n"
              "def outer(replacement):\n    value = input()  # source\n"
              "    def nested(value=(sink_side := replacement)): pass\n"
              "    sink_side(value)  # observed\n")
    _unknown(_validate(tmp_path, source))


def test_unavailable_sideband_cannot_prove_or_refute_normal_positive(tmp_path):
    source = _case("replacement")
    if not hasattr(validator, "_python_local_call_owners"):
        assert _validate(tmp_path, source).evidence[0]["call_link_to_next"] is True
        return
    with isolated_module_state(validator, {"_python_local_call_owners": lambda _source: None}):
        _unknown(_validate(tmp_path, source))


def test_diagnostic_pins_optional(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("", None), ("/unused", None), (None, "abc"), ("", "abc")])
def test_partial_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        monkeypatch.delenv(key, raising=False)
        if value is not None:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


def test_row_cap_unknown_on_otherwise_confirmed_target(tmp_path):
    source = ("def sink_side(value):\n    return value  # sink\n"
              "def outer(replacement):\n    value = input()  # source\n"
              "    noise = replacement\n    noise(value)\n"
              "    sink_side(value)  # observed\n")
    assert _validate(tmp_path, source).evidence[0]["call_link_to_next"] is True
    helper = getattr(validator, "_python_local_call_owners", None)
    if helper is None:
        return
    helper.cache_clear()
    with isolated_module_state(validator, {"_PYTHON_LOCAL_CALL_SCOPE_CAP": 0}):
        _unknown(_validate(tmp_path, source))
