"""Structural call evidence belongs to the step's physical Python body."""

import functools
import hashlib
import os
from pathlib import Path
import textwrap

import pytest

from core.dataflow import structural_validator as validator
from core.testing.module_state import isolated_module_state


_PINS = ("ANALYSIS_CALLSITE_EXPECTED_ROOT", "ANALYSIS_CALLSITE_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    path = Path(validator.__file__).resolve()
    assert path == root / "core/dataflow/structural_validator.py"
    pins = tuple(os.environ.get(name) for name in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty structural callsite diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(path.read_bytes()).hexdigest() == pins[1]
    return path


@pytest.fixture(autouse=True)
def _private_span_memo():
    _origin()
    original = validator._extract_functions_cached
    private = functools.lru_cache(**original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(validator, {"_extract_functions_cached": private}):
        yield


def _validate(tmp_path, source, target=None):
    source = textwrap.dedent(source).lstrip()
    (tmp_path / "sample.py").write_text(source, encoding="utf-8")
    source_line = next(i for i, line in enumerate(source.splitlines(), 1) if "# source" in line)
    if target is None:
        sink_file, sink_source = "sample.py", source
    else:
        sink_file, sink_source = "target.py", textwrap.dedent(target).lstrip()
        (tmp_path / sink_file).write_text(sink_source, encoding="utf-8")
    sink_line = next(i for i, line in enumerate(sink_source.splitlines(), 1) if "# sink" in line)
    return validator.validate_structurally({
        "source": {"file": "sample.py", "line": source_line},
        "sink": {"file": sink_file, "line": sink_line},
    }, tmp_path, language="python")


@pytest.mark.parametrize("source", [
    """
    class Left:
        def handle(self):
            return input()  # source
    class Right:
        def handle(self):
            return sink_side("fixed")
    def sink_side(value):
        return eval(value)  # sink
    """,
    """
    def left():
        def handle():
            return input()  # source
    def right():
        def handle():
            return sink_side("fixed")
    def sink_side(value):
        return eval(value)  # sink
    """,
    """
    def handle():
        return input()  # source
    saved = handle
    def handle():
        return sink_side("fixed")
    def sink_side(value):
        return eval(value)  # sink
    """,
], ids=["classes", "nested", "redefinition"])
def test_forward_call_cannot_be_borrowed_from_another_homonym_body(tmp_path, source):
    result = _validate(tmp_path, source)
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None
    assert not result.refuted


def test_return_hop_cannot_borrow_next_callers_homonym_body(tmp_path):
    result = _validate(tmp_path, """
        def get_input():
            return input()  # source
        class Left:
            def consume(self):
                return eval("fixed")  # sink
        class Right:
            def consume(self):
                return get_input()
    """)
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None
    assert not result.refuted


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "return"])
def test_actual_step_body_call_remains_confirmed_among_homonyms(tmp_path, reverse):
    source = """
        class Left:
            def handle(self):
                value = input()  # source
                return sink_side(value)
        class Right:
            def handle(self):
                return unrelated()
        def sink_side(value):
            return eval(value)  # sink
    """ if not reverse else """
        def get_input():
            return input()  # source
        class Left:
            def consume(self):
                return eval(get_input())  # sink
        class Right:
            def consume(self):
                return unrelated()
    """
    result = _validate(tmp_path, source)
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


def test_unique_unconnected_names_preserve_real_negative(tmp_path):
    result = _validate(tmp_path, """
        def source_side():
            return input()  # source
        def sink_side():
            return eval("fixed")  # sink
    """)
    assert result.verdict == "refuted"
    assert result.evidence[0]["call_link_to_next"] is False


def test_missing_callsite_span_proof_refuses_borrowed_identity(tmp_path, monkeypatch):
    monkeypatch.setattr(validator, "_extract_functions_cached", lambda *_: None)
    result = _validate(tmp_path, """
        def source_side():
            value = input()  # source
            return sink_side(value)
        def sink_side(value):
            return eval(value)  # sink
    """)
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None
    assert not result.refuted


def test_existing_cross_file_import_heuristic_is_not_changed(tmp_path):
    result = _validate(tmp_path, """
        from target import sink_side
        def source_side():
            value = input()  # source
            return sink_side(value)
    """, """
        def sink_side(value):
            return eval(value)  # sink
    """)
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


@pytest.mark.parametrize("name", _PINS)
def test_partial_diagnostic_pins_refuse(monkeypatch, name):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(name, "incomplete")
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


def test_absent_diagnostic_pins_preserve_ordinary_collection(monkeypatch):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    assert _origin().name == "structural_validator.py"
