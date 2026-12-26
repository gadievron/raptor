"""A bare local call does not prove a distinct file's same-named endpoint."""

import functools
import hashlib
import os
from pathlib import Path
import textwrap

import pytest

from core.dataflow import structural_validator as validator
from core.testing.module_state import isolated_module_state


_PINS = ("ANALYSIS_CROSS_FILE_EXPECTED_ROOT", "ANALYSIS_CROSS_FILE_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    path = Path(validator.__file__).resolve()
    assert path == root / "core/dataflow/structural_validator.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty cross-file diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(path.read_bytes()).hexdigest() == pins[1]
    return path


@pytest.fixture(autouse=True)
def _private_source_memos():
    _origin()
    overrides = {}
    for name in (
        "_extract_functions_cached", "_python_default_call_owners",
        "_python_unimported_module_functions",
    ):
        original = getattr(validator, name, None)
        if original is not None:
            overrides[name] = functools.lru_cache(
                **original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(validator, overrides):
        yield


def _write(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    text = textwrap.dedent(content).lstrip()
    path.write_text(text, encoding="utf-8")
    return text


def _line(text, marker):
    rows = [at for at, row in enumerate(text.splitlines(), 1) if marker in row]
    assert len(rows) == 1, (marker, rows)
    return rows[0]


def _path(source_file, source, sink_file, sink):
    return {
        "source": {"file": source_file, "line": _line(source, "# source")},
        "sink": {"file": sink_file, "line": _line(sink, "# sink")},
    }


def _validate(root, source_file, source, sink_file, sink):
    result = validator.validate_structurally(
        _path(source_file, source, sink_file, sink), root, language="python")
    assert len(result.evidence) == 2
    assert all(step["exists"] for step in result.evidence)
    assert result.evidence[0]["file"] == source_file
    assert result.evidence[1]["file"] == sink_file
    return result


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
@pytest.mark.parametrize("files", [("a.py", "b.py"), ("left/shared.py", "right/shared.py")])
def test_local_bare_call_does_not_confirm_other_file_endpoint(tmp_path, kind, files):
    source_file, sink_file = files
    source = _write(tmp_path, source_file, f"""
        {kind} target(value):
            return value
        {kind} entry(value):
            return target(value)  # source
    """)
    sink = _write(tmp_path, sink_file, f"""
        {kind} target(value):
            return value  # sink
    """)
    graph = validator._extract_graph(source, "python")
    assert graph is not None
    calls = [call for call in graph.calls if call.line == _line(source, "# source")]
    assert len(calls) == 1 and calls[0].caller == "entry"
    assert calls[0].chain == ["target"]
    assert not graph.imports
    result = _validate(tmp_path, source_file, source, sink_file, sink)
    assert result.evidence[0]["function"] == "entry"
    assert result.evidence[1]["function"] == "target"
    assert result.evidence[0].get("call_link_to_next") is None
    assert result.verdict == "inconclusive"
    assert not result.refuted


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_actual_same_file_local_call_still_confirms(tmp_path, kind):
    source = _write(tmp_path, "a.py", f"""
        {kind} target(value):
            return value  # sink
        {kind} entry(value):
            return target(value)  # source
    """)
    result = _validate(tmp_path, "a.py", source, "a.py", source)
    assert result.evidence[0]["call_link_to_next"] is True
    assert result.verdict == "confirmed"


@pytest.mark.parametrize("alias", ["target", "forward"])
def test_actual_imported_cross_file_call_still_confirms(tmp_path, alias):
    suffix = "" if alias == "target" else " as forward"
    source = _write(tmp_path, "a.py", f"""
        from b import target{suffix}
        def entry(value):
            return {alias}(value)  # source
    """)
    sink = _write(tmp_path, "b.py", """
        def target(value):
            return value  # sink
    """)
    result = _validate(tmp_path, "a.py", source, "b.py", sink)
    assert result.evidence[0]["call_link_to_next"] is True
    assert result.verdict == "confirmed"


@pytest.mark.parametrize("alias", ["b", "remote"])
def test_qualified_cross_file_call_with_local_namesake_still_confirms(tmp_path, alias):
    suffix = "" if alias == "b" else " as remote"
    source = _write(tmp_path, "a.py", f"""
        import b{suffix}
        def target(value):
            return value
        def entry(value):
            return {alias}.target(value)  # source
    """)
    sink = _write(tmp_path, "b.py", """
        def target(value):
            return value  # sink
    """)
    result = _validate(tmp_path, "a.py", source, "b.py", sink)
    assert result.evidence[0]["call_link_to_next"] is True
    assert result.verdict == "confirmed"


def test_explicit_import_rebinding_is_outside_collision_refinement(tmp_path):
    source = _write(tmp_path, "a.py", """
        def target(value):
            return value
        from b import target
        def entry(value):
            return target(value)  # source
    """)
    sink = _write(tmp_path, "b.py", """
        def target(value):
            return value  # sink
    """)
    result = _validate(tmp_path, "a.py", source, "b.py", sink)
    assert result.evidence[0]["call_link_to_next"] is True
    assert result.verdict == "confirmed"


def test_cross_file_same_name_without_call_stays_unknown(tmp_path):
    source = _write(tmp_path, "a.py", """
        def target(value):
            return value
        def entry(value):
            return value  # source
    """)
    sink = _write(tmp_path, "b.py", """
        def target(value):
            return value  # sink
    """)
    result = _validate(tmp_path, "a.py", source, "b.py", sink)
    assert result.evidence[0].get("call_link_to_next") is None
    assert result.verdict == "inconclusive"
    assert not result.refuted


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    assert _origin().name == "structural_validator.py"


@pytest.mark.parametrize("present,value", [(0, "x"), (1, "x"), (0, ""), (1, "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, present, value):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(_PINS[present], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()
