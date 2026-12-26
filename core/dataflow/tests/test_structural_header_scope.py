"""Default-expression observations do not prove a named body's call links."""

import functools
import hashlib
import os
from pathlib import Path
import textwrap

import pytest

from core.dataflow import structural_validator as validator
from core.testing.module_state import isolated_module_state


_PINS = ("ANALYSIS_HEADER_SCOPE_EXPECTED_ROOT", "ANALYSIS_HEADER_SCOPE_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    path = Path(validator.__file__).resolve()
    assert path == root / "core/dataflow/structural_validator.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty structural header diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(path.read_bytes()).hexdigest() == pins[1]
    return path


@pytest.fixture(autouse=True)
def _private_source_memos():
    _origin()
    overrides = {}
    for name in ("_extract_functions_cached", "_python_default_call_owners"):
        original = getattr(validator, name, None)
        if original is not None:
            overrides[name] = functools.lru_cache(**original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(validator, overrides):
        yield


def _row(source, marker):
    rows = [at for at, text in enumerate(source.splitlines(), 1) if marker in text]
    assert len(rows) == 1, (marker, rows)
    return rows[0]


def _validate(tmp_path, source, *, observed_caller=None, observed_chain="sink_side", marker="# default"):
    source = textwrap.dedent(source).lstrip()
    path = tmp_path / "sample.py"
    path.write_text(source, encoding="utf-8")
    if observed_caller is not None:
        # Original producer and real source are retained in the witness.
        # No fabricated graph or replacement caller/flow oracle is installed.
        graph = validator._extract_graph(source, "python")
        assert graph is not None
        calls = [call for call in graph.calls
                 if call.line == _row(source, marker) and call.chain == [observed_chain]]
        assert calls and all(call.caller == observed_caller for call in calls)
    result = validator.validate_structurally({
        "source": {"file": "sample.py", "line": _row(source, "# source")},
        "sink": {"file": "sample.py", "line": _row(source, "# sink")},
    }, tmp_path, language="python")
    assert len(result.evidence) == 2
    assert result.evidence[0]["line"] == _row(source, "# source")
    assert result.evidence[1]["line"] == _row(source, "# sink")
    return result


def _uncertain(result):
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None
    assert not result.refuted


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_default_call_cannot_refute_true_enclosing_source_path(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def outer():
            value = input()  # source
            {kind} inner(arg=sink_side(value)):  # default
                pass
        def sink_side(value):
            return eval(value)  # sink
    """, observed_caller="inner")
    assert result.evidence[0]["function"] == "outer"
    assert result.evidence[1]["function"] == "sink_side"
    _uncertain(result)


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_keyword_default_has_the_same_unproved_caller(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def outer():
            value = input()  # source
            {kind} inner(*, arg=sink_side(value)):  # default
                pass
        def sink_side(value):
            return eval(value)  # sink
    """, observed_caller="inner")
    _uncertain(result)


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_body_cannot_borrow_its_own_earlier_default_call(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def sink_side(value):
            return eval(value)  # sink
        {kind} source_side(arg=sink_side("0")):  # default
            return input()  # source
    """, observed_caller="source_side")
    assert result.evidence[0]["function"] == "source_side"
    _uncertain(result)


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_homonymous_outer_and_inner_default_stays_unknown(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def run():
            value = input()  # source
            {kind} run(arg=sink_side(value)):  # default
                pass
        def sink_side(value):
            return eval(value)  # sink
    """, observed_caller="run")
    _uncertain(result)


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_default_endpoint_is_not_proof_of_one_nested_body(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def outer():
            {kind} inner(
                value=input(),  # source; default
            ):
                return eval(value)  # sink
            return inner
    """, observed_caller="inner", observed_chain="input", marker="# source")
    _uncertain(result)


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_genuine_outer_body_edge_survives_default_uncertainty(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def unrelated():
            return 0
        def outer():
            value = input()  # source
            {kind} inner(arg=unrelated()):  # default
                pass
            return sink_side(value)
        def sink_side(value):
            return eval(value)  # sink
    """, observed_caller="inner", observed_chain="unrelated")
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_decorator_call_keeps_its_real_outer_context(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def outer():
            value = input()  # source
            @sink_side(value)  # decorator
            {kind} inner():
                pass
        def sink_side(value):
            eval(value)  # sink
            return lambda function: function
    """, observed_caller="outer", marker="# decorator")
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_actual_named_body_call_is_not_removed_with_the_default(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def unrelated():
            return 0
        {kind} source_side(arg=unrelated()):  # default
            value = input()  # source
            return sink_side(value)
        def sink_side(value):
            return eval(value)  # sink
    """, observed_caller="source_side", observed_chain="unrelated")
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_same_line_default_and_body_cannot_supply_column_ownership(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def sink_side(value):
            return eval(value)  # sink
        {kind} source_side(arg=sink_side("0")): return input()  # source; default
    """, observed_caller="source_side", marker="# source")
    _uncertain(result)


@pytest.mark.parametrize("default", [
    'lambda: sink_side("0")',
    '(sink_side("0") for unused in [])',
], ids=["lambda-body", "generator-body"])
def test_default_subtree_calls_are_uncertain_not_proof_of_eager_execution(tmp_path, default):
    result = _validate(tmp_path, f"""
        def sink_side(value):
            return eval(value)  # sink
        def source_side(arg={default}):  # default
            return input()  # source
    """, observed_caller="source_side")
    _uncertain(result)


def test_unrelated_default_does_not_weaken_real_negative(tmp_path):
    result = _validate(tmp_path, """
        def unrelated(arg=len(())):
            return arg
        def source_side():
            return input()  # source
        def sink_side(value):
            return eval(value)  # sink
    """)
    assert result.verdict == "refuted"
    assert result.evidence[0]["call_link_to_next"] is False


def test_unavailable_default_ownership_is_not_absence_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(validator, "_python_default_call_owners", lambda _content: None, raising=False)
    result = _validate(tmp_path, """
        def outer():
            value = input()  # source
            def inner(arg=sink_side(value)):
                pass
        def sink_side(value):
            return eval(value)  # sink
    """)
    _uncertain(result)


def test_default_scope_cap_refuses_partial_ownership(tmp_path, monkeypatch):
    monkeypatch.setattr(validator, "_PYTHON_DEFAULT_CALL_SCOPE_CAP", 0, raising=False)
    result = _validate(tmp_path, """
        def outer():
            value = input()  # source
            def inner(arg=sink_side(value)):
                pass
        def sink_side(value):
            return eval(value)  # sink
    """)
    _uncertain(result)


def test_ordinary_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    assert _origin().name == "structural_validator.py"


@pytest.mark.parametrize("name", _PINS)
def test_partial_diagnostic_pins_refuse(monkeypatch, name):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(name, "partial")
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


def _missing_repo(tmp_path, kind, source):
    root = tmp_path / "repo"
    root.mkdir()
    source = textwrap.dedent(source).lstrip()
    (root / "sample.py").write_text(source, encoding="utf-8")
    if kind == "missing":
        target = "missing.py"
    else:
        outside = tmp_path / "outside.py"
        outside.write_text("def outside(): return 0\n", encoding="utf-8")
        target = "../outside.py" if kind == "parent-escape" else str(outside.resolve())
    return root, target, source


@pytest.mark.parametrize("kind", ["missing", "parent-escape", "absolute-escape"])
@pytest.mark.parametrize("has_default", [False, True], ids=["empty-default-set", "default-present"])
def test_unresolved_next_file_never_uses_an_uninitialized_line(tmp_path, kind, has_default):
    source = """
        def outer():
            value = input()  # source
            def inner(arg=ordinary()):
                pass
            return value
        def ordinary():
            return 0
    """ if has_default else """
        def outer():
            value = input()  # source
            return value
    """
    root, target, source = _missing_repo(tmp_path, kind, source)
    result = validator.validate_structurally({
        "source": {"file": "sample.py", "line": _row(source, "# source")},
        "sink": {"file": target, "line": 19},
    }, root, language="python")
    _uncertain(result)
    assert len(result.evidence) == 2
    assert result.evidence[0]["exists"] is True
    assert result.evidence[1]["exists"] is False
    assert result.evidence[1]["line"] == 19


@pytest.mark.parametrize("next_line", [None, 0], ids=["none", "zero"])
def test_missing_next_file_keeps_original_optional_line_normalization(tmp_path, next_line):
    root, target, source = _missing_repo(tmp_path, "missing", """
        def outer():
            return input()  # source
    """)
    result = validator.validate_structurally({
        "source": {"file": "sample.py", "line": _row(source, "# source")},
        "sink": {"file": target, "line": next_line},
    }, root, language="python")
    _uncertain(result)
    assert result.evidence[1]["exists"] is False
    assert result.evidence[1]["line"] == 0


@pytest.mark.parametrize("kind", ["missing", "parent-escape", "absolute-escape"])
def test_prior_next_line_is_not_reused_for_later_unresolved_step(tmp_path, kind):
    root, target, source = _missing_repo(tmp_path, kind, """
        def outer():
            value = input()  # source
            return value  # middle
    """)
    result = validator.validate_structurally({
        "source": {"file": "sample.py", "line": _row(source, "# source")},
        "steps": [{"file": "sample.py", "line": _row(source, "# middle")}],
        "sink": {"file": target, "line": 19},
    }, root, language="python")
    assert len(result.evidence) == 3
    assert result.evidence[0]["call_link_to_next"] is True
    assert result.evidence[1].get("call_link_to_next") is None
    assert result.evidence[1]["line"] == _row(source, "# middle")
    assert result.evidence[2]["exists"] is False
    assert result.evidence[2]["line"] == 19
    assert not result.refuted


@pytest.mark.parametrize("kind", ["def", "async def"], ids=["sync", "async"])
def test_module_default_flow_is_uncertain_not_a_refuted_named_body_gap(tmp_path, kind):
    result = _validate(tmp_path, f"""
        def sink_side(value):
            return eval(value)  # sink
        value = input()  # source
        {kind} inner(arg=sink_side(value)):  # default
            pass
    """, observed_caller="inner")
    assert result.evidence[0].get("function") is None
    assert result.evidence[1]["function"] == "sink_side"
    _uncertain(result)


def test_real_module_body_call_survives_module_default_uncertainty(tmp_path):
    result = _validate(tmp_path, """
        def sink_side(value):
            return eval(value)  # sink
        def ordinary():
            return 0
        value = input()  # source
        sink_side(value)
        def inner(arg=ordinary()):  # default
            pass
    """, observed_caller="inner", observed_chain="ordinary")
    assert result.evidence[0].get("function") is None
    assert result.verdict == "confirmed"
    assert result.evidence[0]["call_link_to_next"] is True
