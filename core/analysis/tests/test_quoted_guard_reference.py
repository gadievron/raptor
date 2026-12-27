"""Literal names cannot establish guards on unrelated Python values."""

import hashlib
import os
from pathlib import Path
import warnings

import pytest

from core.analysis import cfg_builder, cfg_conditions, guard_bypass


_PIN_NAMES = (
    "ANALYSIS_GUARD_REFERENCE_EXPECTED_ROOT",
    "ANALYSIS_GUARD_REFERENCE_CONDITIONS_SHA256",
    "ANALYSIS_GUARD_REFERENCE_BYPASS_SHA256",
    "ANALYSIS_GUARD_REFERENCE_BUILDER_SHA256",
)


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    modules = (cfg_conditions, guard_bypass, cfg_builder)
    relatives = (
        "core/analysis/cfg_conditions.py",
        "core/analysis/guard_bypass.py",
        "core/analysis/cfg_builder.py",
    )
    actual = [Path(module.__file__).resolve() for module in modules]
    assert actual == [root / relative for relative in relatives]
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(value for value in pins), "partial or empty guard-reference diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_production_origins():
    _assert_original_origins()


def _cfg(condition, variable="data"):
    source = (
        f"def handle({variable}, status, label):\n"
        f"    source_marker = {variable}\n"
        f"    if {condition}:\n"
        f"        sink_marker = {variable}\n"
    )
    graph = cfg_builder.build_python_cfg(source, "handle")
    assert graph is not None and graph.branch_guards is not None
    assert any(fact.condition == condition for fact in graph.branch_guards)
    return graph


@pytest.mark.parametrize("condition", [
    'status == "data"',
    "status == 'data'",
    'status == r"data"',
    'status == b"data"',
    'status == """data"""',
    'f"data:{status}" == label',
    '"data".startswith(status)',
])
def test_literal_name_cannot_close_original_cfg_bypass(condition):
    graph = _cfg(condition)
    result = guard_bypass.query(graph, "data", 2, 4)
    assert result.confidence == "structural"
    assert result.smt_verdict is None
    assert result.is_bypassed()
    assert any(path[0] == 2 and path[-1] == 4 for path in result.bypassable_paths)
    assert result.constraining_guards == []
    assert result.must_visit_guards == []


def test_comment_name_in_original_multiline_condition_does_not_close_bypass():
    source = (
        "def handle(data, status):\n"
        "    source_marker = data\n"
        "    if (\n"
        "        status  # data\n"
        "        == 'ok'\n"
        "    ):\n"
        "        sink_marker = data\n"
    )
    graph = cfg_builder.build_python_cfg(source, "handle")
    assert graph is not None and graph.branch_guards is not None
    assert any("# data" in fact.condition for fact in graph.branch_guards)
    result = guard_bypass.query(graph, "data", 2, 7)
    assert result.confidence == "structural"
    assert result.smt_verdict is None
    assert result.is_bypassed()
    assert any(path[0] == 2 and path[-1] == 7 for path in result.bypassable_paths)
    assert result.constraining_guards == []


@pytest.mark.parametrize("condition", [
    'data == "allow"',
    "data.flag == status",
    'f"{data}" == status',
    "data",
])
def test_actual_variable_guard_remains_selected(condition):
    result = guard_bypass.query(_cfg(condition), "data", 2, 4)
    assert result.confidence == "structural"
    assert result.smt_verdict is None
    assert not result.is_bypassed()
    assert len(result.constraining_guards) == 1
    assert "data" in result.constraining_guards[0].condition.references
    assert len(result.must_visit_guards) == 1


def test_unicode_name_in_quoted_condition_remains_an_actual_guard():
    result = guard_bypass.query(_cfg('δ == "allow"', variable="δ"), "δ", 2, 4)
    assert result.confidence == "structural"
    assert result.smt_verdict is None
    assert not result.is_bypassed()
    assert len(result.constraining_guards) == 1
    assert "δ" in result.constraining_guards[0].condition.references


@pytest.mark.parametrize("text,expected", [
    ('status == "data"', {"status"}),
    ('status == "data.field"', {"status"}),
    ('"data".lower() == status', {"status"}),
    ('obj.data == "ignored"', {"obj.data", "obj"}),
    ('holder.user.is_admin == "data"', {"holder.user.is_admin", "holder"}),
    ('f"data:{status}" == label', {"status", "label"}),
    ('f"{data!r:>{width}}" == status', {"data", "width", "status"}),
    ("status > 0 # data", {"status"}),
    ("status # data\n == 'ok'", {"status"}),
    ('record(data="value", state=status)', {"record", "status"}),
    ('δ == "data"', {"δ"}),
])
def test_reference_inventory_keeps_real_names_and_dotted_roots(text, expected):
    assert cfg_conditions.extract_references(text) == frozenset(expected)


@pytest.mark.parametrize("text,expected", [
    ("x > 0", {"x"}),
    ("not x and y or None", {"x", "y"}),
    ("user.is_allowed()", {"user.is_allowed", "user"}),
    ("a.b.c", {"a.b.c", "a"}),
])
def test_unquoted_expression_policy_is_unchanged(text, expected):
    assert cfg_conditions.extract_references(text) == frozenset(expected)


@pytest.mark.parametrize("text", ["status ??? 'data'", "status == 'data"])
def test_unsupported_syntax_retains_legacy_unqualified_fallback(text):
    # This is compatibility, not a complete or conservative guard proof.
    assert cfg_conditions.extract_references(text) == frozenset({"status", "data"})


def test_large_valid_original_condition_does_not_restore_literal_name():
    condition = " and ".join(['status == "data"'] * 4096)
    result = guard_bypass.query(_cfg(condition), "data", 2, 4)
    assert result.confidence == "structural"
    assert result.smt_verdict is None
    assert result.is_bypassed()
    assert result.constraining_guards == []


def test_reference_parsing_does_not_emit_source_bearing_syntax_warning():
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always", SyntaxWarning)
        references = cfg_conditions.extract_references(r'status == "\data"')
    assert references == frozenset({"status"})
    assert not seen


def test_generic_collection_needs_no_task_only_diagnostic_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


@pytest.mark.parametrize("name", _PIN_NAMES)
def test_partial_diagnostic_pins_refuse(monkeypatch, name):
    for other in _PIN_NAMES:
        monkeypatch.delenv(other, raising=False)
    monkeypatch.setenv(name, "incomplete")
    with pytest.raises(AssertionError, match="partial or empty"):
        _assert_original_origins()


def test_empty_diagnostic_pins_refuse(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.setenv(name, "")
    with pytest.raises(AssertionError, match="partial or empty"):
        _assert_original_origins()


@pytest.mark.parametrize("text,qualified,base", [
    ('int.value == "ok"', "int.value", "int"),
    ("int.value > 0", "int.value", "int"),
    ('float.holder.value == "ok"', "float.holder.value", "float"),
    ("float.holder.value > 0", "float.holder.value", "float"),
])
def test_keyword_root_keeps_full_qualified_reference(text, qualified, base):
    references = cfg_conditions.extract_references(text)
    assert qualified in references
    assert base not in references


@pytest.mark.parametrize("right", ['"ok"', "status"])
def test_keyword_root_field_guard_remains_selected_by_original_query(right):
    source = (
        "def handle(int, status):\n"
        "    source_marker = int.value\n"
        f"    if int.value == {right}:\n"
        "        sink_marker = int.value\n"
    )
    graph = cfg_builder.build_python_cfg(source, "handle")
    assert graph is not None and graph.branch_guards is not None
    result = guard_bypass.query(graph, "int.value", 2, 4)
    assert result.confidence == "structural"
    assert result.smt_verdict is None
    assert not result.is_bypassed()
    assert len(result.constraining_guards) == 1
    assert "int.value" in result.constraining_guards[0].condition.references
    assert "int" not in result.constraining_guards[0].condition.references
    assert len(result.must_visit_guards) == 1
