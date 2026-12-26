"""Rust type namespace punctuation must not create formal taint slots."""
import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import taint_multi_lang as implementation
from core.evidence import EvidenceTier

_PINS = ("ANALYSIS_RUST_FORMAL_COLON_ROOT", "ANALYSIS_RUST_FORMAL_COLON_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(implementation.__file__).resolve()
    assert actual == root / "core/analysis/taint_multi_lang.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Rust formal-colon diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _observe(parameters, body, *, generic="", method=False):
    prefix = ("use std::collections::HashMap;\nuse std::process::Command;\n"
              "mod types { pub struct Marker; }\n")
    function = "fn run" + generic + "(" + parameters + ") {\n" + body + "\n}\n"
    source = prefix + ("struct Runner;\nimpl Runner {\n" + function + "}\n" if method else function)
    summary = implementation._extract_rust_summaries(source, "public.rs").get("run")
    rules = ([(rule.source_param, rule.source_index, rule.sink_call, rule.sink_arg_index)
              for rule in summary.taint_rules] if summary is not None else None)
    return summary, rules


def _check_heuristic(summary):
    assert summary is not None
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(rule.evidence_tier is EvidenceTier.HEURISTIC for rule in summary.taint_rules)


@pytest.mark.parametrize("data_type", [
    "HashMap<String, types::Marker>",
    "HashMap<String, std::string::String>",
    "Result<String, types::Marker>",
    "HashMap<String, types :: Marker>",
])
def test_qualified_type_fragment_cannot_shift_real_command_parameter_index(data_type):
    summary, rules = _observe("unused: " + data_type + ", command: String", "Command::new(command);")
    _check_heuristic(summary)
    assert rules == [("command", 1, "Command::new", 0)]
    assert "Command::new" in summary.callees


@pytest.mark.parametrize("word,data_type", [
    ("types", "HashMap<String, types::Marker>"),
    ("std", "HashMap<String, std::string::String>"),
], ids=["types", "std"])
def test_type_namespace_word_is_not_a_nonexistent_formal_origin(word, data_type):
    summary, rules = _observe("unused: " + data_type,
                              "let " + word + ' = "safe";\nCommand::new(' + word + ");")
    _check_heuristic(summary)
    assert rules == []
    assert "Command::new" in summary.callees


def test_genuine_same_spelled_formal_is_kept_once_at_its_real_index():
    summary, rules = _observe("unused: HashMap<String, types::Marker>, types: String", "Command::new(types);")
    _check_heuristic(summary)
    assert rules == [("types", 1, "Command::new", 0)]


@pytest.mark.parametrize("formal", ["command: ::std::string::String", "command : ::std::string::String"])
def test_single_formal_colon_followed_by_spaced_absolute_type_is_preserved(formal):
    summary, rules = _observe("unused: HashMap<String, types::Marker>, " + formal, "Command::new(command);")
    _check_heuristic(summary)
    assert rules == [("command", 1, "Command::new", 0)]


def test_reference_and_lifetime_keep_the_real_formal_slot():
    summary, rules = _observe("unused: HashMap<String, types::Marker>, command: &'a str",
                              "Command::new(command);", generic="<'a>")
    _check_heuristic(summary)
    assert rules == [("command", 1, "Command::new", 0)]


@pytest.mark.parametrize("method", [False, True])
def test_mut_and_method_receiver_conventions_keep_explicit_parameter_indices(method):
    parameters = "unused: HashMap<String, types::Marker>, mut command: String"
    if method:
        parameters = "&self, " + parameters
    summary, rules = _observe(parameters, "Command::new(command);", method=method)
    _check_heuristic(summary)
    assert rules == [("command", 1, "Command::new", 0)]


def test_real_namespace_call_in_body_remains_an_observed_callee():
    summary, rules = _observe("unused: HashMap<String, types::Marker>, command: String",
                              "std::mem::drop(unused);\nCommand::new(command);")
    _check_heuristic(summary)
    assert rules == [("command", 1, "Command::new", 0)]
    assert "std::mem::drop" in summary.callees
    assert "Command::new" in summary.callees


def test_simple_formal_neighbor_keeps_index_zero():
    summary, rules = _observe("command: String", "Command::new(command);")
    _check_heuristic(summary)
    assert rules == [("command", 0, "Command::new", 0)]


@pytest.mark.parametrize("ambiguous", ["command:::std::string::String", "command::std::string::String"])
def test_ambiguous_adjacent_colons_are_not_claimed_as_valid_named_formals(ambiguous):
    # These are unsupported/malformed signature inputs, not valid-program
    # defect witnesses or a promise to parse general Rust type syntax.
    summary, rules = _observe(ambiguous, "Command::new(command);")
    _check_heuristic(summary)
    assert rules == []


def test_unmodelled_local_alias_is_not_promoted_by_type_fragment_recovery():
    summary, rules = _observe("unused: HashMap<String, types::Marker>, command: String",
                              "let alias = command;\nCommand::new(alias);")
    _check_heuristic(summary)
    assert rules == []


def test_origin_ordinary_unpinned_mode(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("values", [("/tmp/unused", None), (None, "0" * 64), ("", "0" * 64), ("/tmp/unused", "")])
def test_origin_partial_or_empty_pins_are_refused(monkeypatch, values):
    for key, value in zip(_PINS, values):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial"):
        _origin()


def test_origin_complete_actual_pins_are_accepted(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(implementation.__file__).read_bytes()).hexdigest())
    _origin()


def test_origin_complete_wrong_hash_is_refused(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
