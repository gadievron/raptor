"""Noncode boolean words must not veto an existing literal-branch hint."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import taint_multi_lang as original
from core.evidence import EvidenceTier

_PINS = ("ANALYSIS_GO_BOOL_ROOT", "ANALYSIS_GO_BOOL_SHA256")
_TRUE_BODY = 'func run(input string) string { if true { return input }; return "" }\n'
_FALSE_BODY = 'func run(input string) string { if false { return "" } else { return input } }\n'


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/taint_multi_lang.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Go boolean-view pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _observe(source):
    direct = original._extract_go_summaries(source, "boolean.go")
    dispatched = original.extract_summaries_for_file(source, "boolean.go")
    encoded = {name: summary.to_dict() for name, summary in direct.items()}
    dispatched_encoded = {name: summary.to_dict() for name, summary in dispatched.items()}
    return direct, encoded, dispatched_encoded


def _rules(summary):
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("prefix", [
    "// true in prose\n",
    "/* true in prose */\n",
    'var note = "true"\n',
    'var note = `true`\n',
], ids=["line-comment", "block-comment", "string", "raw-string"])
def test_noncode_true_word_does_not_remove_literal_return_origin(prefix):
    source = "package owned\n" + prefix + _TRUE_BODY
    direct, encoded, dispatched = _observe(source)
    assert set(direct) == {"run"}
    summary = direct["run"]
    assert summary.function == "run" and summary.file == "boolean.go"
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert _rules(summary) == {("input", 0, "return", 0)}
    assert encoded == dispatched


@pytest.mark.parametrize("prefix", ["// false in prose\n", 'var note = "false"\n'], ids=["comment", "string"])
def test_noncode_false_word_keeps_the_existing_else_origin(prefix):
    direct, encoded, dispatched = _observe("package owned\n" + prefix + _FALSE_BODY)
    assert set(direct) == {"run"}
    assert _rules(direct["run"]) == {("input", 0, "return", 0)}
    assert encoded == dispatched


@pytest.mark.parametrize("body", [_TRUE_BODY, _FALSE_BODY], ids=["true", "false"])
def test_ordinary_literal_branch_keeps_its_original_rule(body):
    direct, encoded, dispatched = _observe("package owned\n" + body)
    assert set(direct) == {"run"}
    assert _rules(direct["run"]) == {("input", 0, "return", 0)}
    assert encoded == dispatched


@pytest.mark.parametrize("source", [
    "package owned\nvar true = false\n" + _TRUE_BODY,
    "package owned\nvar false = true\n" + _FALSE_BODY,
    'package owned\nfunc run(input string, true bool) string { if true { return input }; return "" }\n',
], ids=["package-true", "package-false", "formal-true"])
def test_actual_code_boolean_bindings_still_decline_literal_proof(source):
    direct, encoded, dispatched = _observe(source)
    summary = direct.get("run")
    rules = set() if summary is None else _rules(summary)
    # Absence is unsupported/unknown, never a proof of a clean return.
    assert ("input", 0, "return", 0) not in rules
    assert encoded == dispatched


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
    with pytest.raises(AssertionError, match="partial Go boolean-view"):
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
