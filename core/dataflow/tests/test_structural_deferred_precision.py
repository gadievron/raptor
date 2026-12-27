"""Anonymous deferred bodies cannot prove a named body's direct call links."""

import functools
import hashlib
import os
from pathlib import Path
import textwrap

import pytest

from core.dataflow import structural_validator as validator
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_DEFERRED_EXPECTED_ROOT", "ANALYSIS_DEFERRED_EXPECTED_SHA")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(validator.__file__).resolve()
    assert actual == root / "core/dataflow/structural_validator.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty deferred diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _private_source_memos():
    _origin()
    overrides = {}
    for name in ("_extract_functions_cached", "_python_default_call_owners",
                 "_python_unimported_module_functions", "_python_deferred_call_owners"):
        original = getattr(validator, name, None)
        if original is not None:
            overrides[name] = functools.lru_cache(**original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(validator, overrides):
        yield


def _line(source, marker):
    rows = [at for at, row in enumerate(source.splitlines(), 1) if marker in row]
    assert len(rows) == 1
    return rows[0]


def _case(statement, asynchronous=""):
    return ("def sink_side(value):\n    return value  # sink\n\n"
            + asynchronous + "def outer():\n"
            + "    value = input()  # source\n"
            + textwrap.indent(statement, "    ") + "\n"
            + "    return value\n")


def _validate(tmp_path, source, *, caller="outer", chain=("sink_side",),
              observed_marker="# observed"):
    source = textwrap.dedent(source).lstrip()
    (tmp_path / "sample.py").write_text(source, encoding="utf-8")
    if observed_marker is not None:
        # Original graph/source witness: no fabricated graph or replacement parser.
        graph = validator._extract_graph(source, "python")
        assert graph is not None
        calls = [call for call in graph.calls
                 if call.line == _line(source, observed_marker) and tuple(call.chain) == chain]
        assert calls and all(call.caller == caller for call in calls)
    result = validator.validate_structurally({
        "source": {"file": "sample.py", "line": _line(source, "# source")},
        "sink": {"file": "sample.py", "line": _line(source, "# sink")},
    }, tmp_path, language="python")
    assert len(result.evidence) == 2
    assert result.evidence[0]["file"] == result.evidence[1]["file"] == "sample.py"
    assert result.evidence[0]["line"] == _line(source, "# source")
    assert result.evidence[1]["line"] == _line(source, "# sink")
    return result


def _unknown(result):
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None
    assert not result.refuted


_DEFERRED = [
    "deferred = lambda: sink_side(value)  # observed",
    "deferred = (sink_side(value) for item in (value,))  # observed",
    "deferred = (item for item in (value,) if sink_side(value))  # observed",
    "deferred = (right for left in (value,) for right in sink_side(value))  # observed",
    "deferred = (right for left in (value,) for right in (value,) if sink_side(value))  # observed",
]


@pytest.mark.parametrize("asynchronous", ["", "async "], ids=["sync", "async"])
@pytest.mark.parametrize("statement", _DEFERRED,
                         ids=["lambda-body", "generator-body", "generator-filter",
                              "generator-later-iterable", "generator-later-filter"])
def test_deferred_observation_cannot_supply_outer_named_edge(tmp_path, statement, asynchronous):
    result = _validate(tmp_path, _case(statement, asynchronous))
    assert result.evidence[0]["function"] == "outer"
    assert result.evidence[1]["function"] == "sink_side"
    _unknown(result)


@pytest.mark.parametrize("statement", _DEFERRED[:2], ids=["lambda", "generator"])
def test_module_scope_does_not_borrow_deferred_call(tmp_path, statement):
    source = ("def sink_side(value):\n    return value  # sink\n"
              "value = input()  # source\n" + statement + "\n")
    result = _validate(tmp_path, source, caller=None)
    assert result.evidence[0].get("function") is None
    _unknown(result)


@pytest.mark.parametrize("statement", ["deferred = lambda: eval(value)",
                                      "deferred = (eval(value) for item in (value,))"],
                         ids=["lambda", "generator"])
def test_deferred_endpoint_cannot_use_same_named_function_shortcut(tmp_path, statement):
    source = ("def outer():\n    value = input()  # source\n    "
              + statement + "  # sink\n    return value\n")
    result = _validate(tmp_path, source, chain=("eval",), observed_marker="# sink")
    _unknown(result)


@pytest.mark.parametrize("statement", [
    "deferred = (\n    lambda supplied=sink_side(value):  # observed\n    sink_side(value)  # deferred\n)",
    "deferred = (\n    sink_side(value)  # deferred\n    for item in sink_side(value)  # observed\n)",
    "materialized = [sink_side(value) for item in (value,)]  # observed",
], ids=["lambda-default", "generator-first-iterable", "eager-list"])
def test_eager_matching_call_survives_deferred_body_on_other_line(tmp_path, statement):
    result = _validate(tmp_path, _case(statement))
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


def test_independent_named_body_call_survives_same_target_deferred_call(tmp_path):
    result = _validate(tmp_path, _case(
        "deferred = lambda: sink_side(value)\nsink_side(value)  # observed"))
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


def test_unrelated_scope_deferred_call_does_not_weaken_real_negative(tmp_path):
    source = ("def sink_side(value):\n    return value  # sink\n"
              "def outer():\n    value = input()  # source\n    return value\n"
              "def elsewhere():\n    deferred = lambda: sink_side('0')  # observed\n"
              "    return deferred\n")
    result = _validate(tmp_path, source, caller="elsewhere")
    assert result.verdict == "refuted"
    assert result.evidence[0]["call_link_to_next"] is False


def test_reverse_hop_cannot_borrow_deferred_call_from_return_destination(tmp_path):
    source = ("def producer():\n    return input()  # source\n"
              "def outer(value):\n    deferred = lambda: producer()  # observed\n"
              "    return value  # sink\n")
    result = _validate(tmp_path, source, chain=("producer",))
    _unknown(result)


@pytest.mark.parametrize("statement", [
    "deferred = lambda supplied=sink_side(value): sink_side(value)  # observed",
    "deferred = (sink_side(value) for item in sink_side(value))  # observed",
], ids=["lambda", "generator"])
def test_same_line_eager_and_deferred_calls_keep_uncertain_ownership(tmp_path, statement):
    _unknown(_validate(tmp_path, _case(statement)))


@pytest.mark.parametrize("kind", ["unavailable", "cap"])
def test_unavailable_or_capped_deferred_ownership_cannot_refute(tmp_path, monkeypatch, kind):
    source = _case("deferred = lambda: sink_side(value)\nsink_side(value)  # observed")
    result = _validate(tmp_path, source)
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True
    if kind == "unavailable":
        monkeypatch.setattr(validator, "_python_deferred_call_owners", lambda _source: None,
                            raising=False)
    else:
        monkeypatch.setattr(validator, "_PYTHON_DEFERRED_CALL_SCOPE_CAP", 0, raising=False)
        memo = getattr(validator, "_python_deferred_call_owners", None)
        if memo is not None:
            memo.cache_clear()
    _unknown(_validate(tmp_path, source))


def test_unavailable_source_stays_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(validator, "_read_file_content", lambda *_args, **_kwargs: None)
    result = _validate(tmp_path, _case(_DEFERRED[0]))
    _unknown(result)
    assert all(not row["exists"] for row in result.evidence)


def test_malformed_source_stays_unknown(tmp_path):
    source = ("def outer(:\n    value = input()  # source\n"
              "def sink_side(value):\n    return value  # sink\n")
    _unknown(_validate(tmp_path, source, observed_marker=None))


def test_large_eager_file_does_not_spend_deferred_row_budget(tmp_path):
    # Each of 750 Assign/Name/Store/Constant groups contributes four AST nodes.
    source = _case("\n".join(["pad = 0"] * 750 + ["sink_side(value)  # observed"]))
    assert len(source) < validator.DEFAULT_MAX_SOURCE_CHARS
    result = _validate(tmp_path, source)
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


def test_deferred_row_overcap_declines_partial_ownership(tmp_path):
    limit = getattr(validator, "_PYTHON_DEFERRED_CALL_SCOPE_CAP", 2000)
    statement = "\n".join(
        [f"deferred_{at} = lambda: sink_side(value)" for at in range(limit + 1)]
        + ["sink_side(value)  # observed"]
    )
    source = _case(statement)
    assert len(source) < validator.DEFAULT_MAX_SOURCE_CHARS
    _unknown(_validate(tmp_path, source))


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("which,value", [(0, None), (1, None), (0, ""), (1, "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(validator.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()
