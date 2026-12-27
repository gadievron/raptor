"""Structural source/sink links require one physical callable definition."""

import functools
import hashlib
import json
import os
from pathlib import Path
import textwrap

import pytest

from core.dataflow import structural_validator as validator
from core.testing.module_state import isolated_module_state


_PIN_NAMES = ("ANALYSIS_STRUCTURAL_EXPECTED_ROOT", "ANALYSIS_STRUCTURAL_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(validator.__file__).resolve()
    assert actual == root / "core/dataflow/structural_validator.py"
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(value is not None for value in pins), "partial structural diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    return {"path": str(actual), "sha256": hashlib.sha256(actual.read_bytes()).hexdigest()}


_origin()


@pytest.fixture(autouse=True)
def _private_function_span_memo(monkeypatch):
    original = validator._extract_functions_cached
    private = functools.lru_cache(**original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(validator, {"_extract_functions_cached": private}):
        try:
            yield
        finally:
            monkeypatch.undo()


def _validate(tmp_path, source):
    source = textwrap.dedent(source).lstrip()
    (tmp_path / "sample.py").write_text(source, encoding="utf-8")
    lines = source.splitlines()
    source_line = next(i for i, line in enumerate(lines, 1) if "# source" in line)
    sink_line = next(i for i, line in enumerate(lines, 1) if "# sink" in line)
    return validator.validate_structurally({
        "source": {"file": "sample.py", "line": source_line},
        "sink": {"file": "sample.py", "line": sink_line},
    }, tmp_path, language="python")


@pytest.mark.parametrize("source", [
    """
    class Left:
        def handle(self):
            return input()  # source

    class Right:
        def handle(self):
            return eval("fixed")  # sink
    """,
    """
    def left():
        def handle():
            return input()  # source

    def right():
        def handle():
            return eval("fixed")  # sink
    """,
    """
    def handle():
        return input()  # source

    saved = handle

    def handle():
        return eval("fixed")  # sink
    """,
], ids=["separate-classes", "separate-nested-scopes", "redefined-function"])
def test_distinct_homonym_bodies_are_not_one_call_link(tmp_path, source):
    result = _validate(tmp_path, source)
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None
    assert not result.refuted


def test_same_method_body_still_confirms(tmp_path):
    result = _validate(tmp_path, """
        class Handler:
            def handle(self):
                value = input()  # source
                return eval(value)  # sink
    """)
    assert result.verdict == "confirmed"
    assert result.confidence == "high"
    assert result.evidence[0]["call_link_to_next"] is True


def test_distinct_unique_names_without_edge_keep_original_refutation(tmp_path):
    result = _validate(tmp_path, """
        def source_side():
            return input()  # source

        def sink_side():
            return eval("fixed")  # sink
    """)
    assert result.verdict == "refuted"
    assert result.evidence[0]["call_link_to_next"] is False


@pytest.mark.parametrize("raises", [False, True], ids=["unavailable", "failed"])
def test_missing_span_identity_remains_unknown(tmp_path, monkeypatch, raises):
    def unavailable(*_):
        if raises:
            raise RuntimeError("span extraction unavailable")
        return None

    monkeypatch.setattr(validator, "_extract_functions_cached", unavailable)
    result = _validate(tmp_path, """
        def handle():
            value = input()  # source
            return eval(value)  # sink
    """)
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None
    assert not result.refuted


def test_invalid_python_does_not_create_scope_identity(tmp_path):
    result = _validate(tmp_path, """
        def handle(:
            value = input()  # source
            return eval(value)  # sink
    """)
    assert result.verdict == "inconclusive"
    assert not result.refuted


def test_actual_original_api_origin(tmp_path):
    (tmp_path / "actual-module-origin.json").write_text(json.dumps(_origin(), indent=2) + "\n")


@pytest.mark.parametrize("name", _PIN_NAMES)
def test_partial_diagnostic_pin_cluster_refuses(monkeypatch, name):
    for key in _PIN_NAMES:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(name, "incomplete")
    with pytest.raises(AssertionError, match="partial structural diagnostic pins"):
        _origin()


def test_absent_diagnostic_pins_allow_ordinary_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    assert _origin()["path"].endswith("core/dataflow/structural_validator.py")
