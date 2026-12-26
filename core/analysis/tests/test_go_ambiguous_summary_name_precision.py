"""A short-name Go summary cannot stand for distinct physical methods."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import taint_multi_lang as original
from core.evidence import EvidenceTier

_PINS = ("ANALYSIS_GO_NAME_ROOT", "ANALYSIS_GO_NAME_SHA256")
_PREFIX = 'package owned\nimport ("fmt"; "os/exec")\ntype A struct{}\ntype B struct{}\n'
_SINK = 'func (a A) Run(command string) { exec.Command(command) }\n'
_CLEAN = 'func (b B) Run(ignored string) { fmt.Println("fixed") }\n'


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/taint_multi_lang.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Go summary-name pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _observe(source):
    direct = original._extract_go_summaries(source, "owned.go")
    dispatched = original.extract_summaries_for_file(source, "owned.go")
    records = original._extract_go_functions(original._go_code_only(source))
    encoded = {name: summary.to_dict() for name, summary in direct.items()}
    dispatched_encoded = {name: summary.to_dict() for name, summary in dispatched.items()}
    return direct, records, encoded, dispatched_encoded


def _rules(summary):
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


def test_later_other_receiver_summary_cannot_replace_first_method():
    source = _PREFIX + _SINK + _CLEAN
    direct, records, encoded, dispatched = _observe(source)
    first, first_records, _, _ = _observe('package owned\nimport "os/exec"\ntype A struct{}\n' + _SINK)
    last, last_records, _, _ = _observe('package owned\nimport "fmt"\ntype B struct{}\n' + _CLEAN)
    # All genuine producer/dispatch/serialization observations ran first.
    assert [r[:2] for r in records] == [("Run", ["command"]), ("Run", ["ignored"])]
    assert all(0 <= start < end <= len(source) for _, _, start, end in records)
    assert [r[0] for r in first_records] == ["Run"]
    assert [r[0] for r in last_records] == ["Run"]
    assert _rules(first["Run"]) == {("command", 0, "exec.Command", 0)}
    assert last["Run"].taint_rules == [] and "fmt.Println" in last["Run"].callees
    assert first["Run"].evidence_tier is EvidenceTier.HEURISTIC
    assert last["Run"].evidence_tier is EvidenceTier.HEURISTIC
    assert "Run" not in direct
    assert encoded == dispatched == {}


@pytest.mark.parametrize("declarations", [
    _CLEAN + _SINK,
    _SINK.replace("(a A)", "(a *A)") + _CLEAN,
    _SINK + _CLEAN.replace("(b B)", "(B)"),
    'func (a A) Run(command string) *exec.Cmd { return exec.Command(command) }\n'
    'func (b B) Run(ignored string) string { fmt.Println("fixed"); return "fixed" }\n',
    'func Run(command string) { exec.Command(command) }\n' + _CLEAN,
], ids=["reverse-order", "pointer-owner", "unnamed-owner", "result-bearing", "free-and-method"])
def test_ambiguous_names_refuse_without_merging_or_new_keys(declarations):
    source = _PREFIX + declarations
    direct, records, encoded, dispatched = _observe(source)
    assert len(records) == 2 and [r[0] for r in records] == ["Run", "Run"]
    assert "Run" not in direct
    assert encoded == dispatched == {}


def test_ambiguous_name_does_not_remove_unique_neighbor():
    source = _PREFIX + _SINK + _CLEAN + 'func Keep(value string) { exec.Command(value) }\n'
    direct, records, encoded, dispatched = _observe(source)
    assert [r[0] for r in records] == ["Run", "Run", "Keep"]
    assert set(direct) == {"Keep"}
    assert _rules(direct["Keep"]) == {("value", 0, "exec.Command", 0)}
    assert encoded == dispatched and set(encoded) == {"Keep"}


def test_even_non_emitting_later_declaration_keeps_name_ambiguous():
    source = 'package owned\nimport "os/exec"\ntype A struct{}\ntype B struct{}\n' + _SINK + 'func (b B) Run(ignored string) {}\n'
    direct, records, encoded, dispatched = _observe(source)
    assert [r[0] for r in records] == ["Run", "Run"]
    assert "Run" not in direct and encoded == dispatched == {}


@pytest.mark.parametrize("declaration", [
    _SINK,
    _SINK.replace("(a A)", "(a *A)"),
    'func Run(command string) { exec.Command(command) }\n',
    'func (a A) Run(command string) *exec.Cmd { return exec.Command(command) }\n',
], ids=["ordinary-method", "pointer-method", "ordinary-function", "returned-call"])
def test_unique_declaration_keeps_existing_name_and_rule(declaration):
    source = 'package owned\nimport "os/exec"\ntype A struct{}\n' + declaration
    direct, records, encoded, dispatched = _observe(source)
    assert [r[0] for r in records] == ["Run"]
    assert set(direct) == {"Run"}
    assert direct["Run"].function == "Run" and direct["Run"].file == "owned.go"
    assert _rules(direct["Run"]) == {("command", 0, "exec.Command", 0)}
    assert direct["Run"].evidence_tier is EvidenceTier.HEURISTIC
    assert encoded == dispatched


def test_different_method_names_keep_both_original_summaries():
    source = _PREFIX + _SINK + _CLEAN.replace("Run(", "Other(")
    direct, records, encoded, dispatched = _observe(source)
    assert [r[0] for r in records] == ["Run", "Other"]
    assert set(direct) == {"Run", "Other"}
    assert _rules(direct["Run"]) == {("command", 0, "exec.Command", 0)}
    assert direct["Other"].taint_rules == []
    assert encoded == dispatched


def test_literal_and_comment_method_text_does_not_create_collision():
    source = ('package owned\nimport "os/exec"\ntype A struct{}\n'
              '// func (b B) Run(ignored string) { fake() }\n'
              'var note = "func (b B) Run(ignored string) { fake() }"\n' + _SINK)
    direct, records, encoded, dispatched = _observe(source)
    assert [r[0] for r in records] == ["Run"]
    assert set(direct) == {"Run"}
    assert _rules(direct["Run"]) == {("command", 0, "exec.Command", 0)}
    assert encoded == dispatched


def test_unique_bound_exec_receiver_preserves_existing_member_hint():
    source = ('package owned\ntype Runner struct{}\n'
              'func (r Runner) Command(command string) {}\n'
              'func (exec Runner) Run(user string) { exec.Command(user) }\n')
    direct, records, encoded, dispatched = _observe(source)
    assert [r[0] for r in records] == ["Command", "Run"]
    assert _rules(direct["Run"]) == {("user", 0, "Runner.Command", 0)}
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
    with pytest.raises(AssertionError, match="partial Go summary-name"):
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
