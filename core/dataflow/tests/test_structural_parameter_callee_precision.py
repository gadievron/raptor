"""A formal parameter name cannot identify an unrelated module function."""

import functools
import hashlib
import os
from pathlib import Path

import pytest

from core.dataflow import structural_validator as validator
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_PARAMETER_EXPECTED_ROOT", "ANALYSIS_PARAMETER_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(validator.__file__).resolve()
    assert actual == root / "core/dataflow/structural_validator.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty parameter diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _private_memos():
    _origin()
    names = ("_extract_functions_cached", "_python_default_call_owners",
             "_python_deferred_call_owners", "_python_parameter_call_owners")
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
@pytest.mark.parametrize("parameters", [
    "sink_side", "sink_side, /", "*, sink_side", "*sink_side", "**sink_side",
], ids=["positional", "posonly", "kwonly", "varargs", "kwargs"])
def test_formal_parameter_cannot_prove_module_callee(tmp_path, parameters, asynchronous):
    result = _validate(tmp_path, _case(parameters, asynchronous))
    assert result.evidence[0]["function"] == "outer"
    assert result.evidence[1]["function"] == "sink_side"
    _unknown(result)


@pytest.mark.parametrize("asynchronous", ["", "async "], ids=["sync", "async"])
def test_default_value_cannot_prove_argument_identity(tmp_path, asynchronous):
    _unknown(_validate(tmp_path, _case("sink_side=sink_side", asynchronous)))


@pytest.mark.parametrize("asynchronous", ["", "async "], ids=["sync", "async"])
def test_reverse_hop_cannot_borrow_parameter_call(tmp_path, asynchronous):
    source = ("def producer():\n    return input()  # source\n"
              + asynchronous + "def outer(producer):\n"
              "    value = producer()  # observed\n    return value  # sink\n")
    _unknown(_validate(tmp_path, source, target="producer"))


@pytest.mark.parametrize("asynchronous", ["", "async "], ids=["sync", "async"])
@pytest.mark.parametrize("parameters", ["", "unrelated"], ids=["no-parameter", "other-parameter"])
def test_unshadowed_module_call_keeps_positive(tmp_path, parameters, asynchronous):
    result = _validate(tmp_path, _case(parameters, asynchronous))
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


def test_same_named_body_without_call_does_not_need_parameter_identity(tmp_path):
    source = ("def outer(sink_side):\n    value = input()  # source\n"
              "    return value  # sink\n")
    result = _validate(tmp_path, source, observed=False)
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


@pytest.mark.parametrize("body,verdict,link", [
    ("sink_side(value)", "confirmed", True), ("pass", "refuted", False),
], ids=["positive", "negative"])
def test_unrelated_sibling_parameter_does_not_change_endpoint_proof(tmp_path, body, verdict, link):
    source = _case("", body=body)
    source += "def sibling(sink_side):\n    sink_side('sibling-only')\n"
    result = _validate(tmp_path, source, observed=link)
    assert result.verdict == verdict
    assert result.evidence[0]["call_link_to_next"] is link


@pytest.mark.parametrize("kind", ["unavailable", "cap"])
def test_missing_or_capped_parameter_geometry_stays_unknown(tmp_path, monkeypatch, kind):
    source = _case("") + "def sibling(sink_side):\n    sink_side('sibling-only')\n"
    result = _validate(tmp_path, source)
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True
    if kind == "unavailable":
        monkeypatch.setattr(validator, "_python_parameter_call_owners", lambda _source: None,
                            raising=False)
    else:
        monkeypatch.setattr(validator, "_PYTHON_PARAMETER_CALL_SCOPE_CAP", 0, raising=False)
        memo = getattr(validator, "_python_parameter_call_owners", None)
        if memo is not None:
            memo.cache_clear()
    _unknown(_validate(tmp_path, source))


def test_generic_collection_needs_no_task_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("which,value", [(0, None), (1, None), (0, ""), (1, "")])
def test_partial_or_empty_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(validator.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()
