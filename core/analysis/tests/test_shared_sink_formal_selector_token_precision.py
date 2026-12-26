"""A selected member name is not evidence of a same-spelled formal reference."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import taint_multi_lang as original
from core.evidence import EvidenceTier


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/taint_multi_lang.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_SELECTOR_SOURCE_ROOT", "ANALYSIS_SELECTOR_SOURCE_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial selector source diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_original_source():
    _origin()


def _java(argument):
    return ("class C { String cmd; void f(String cmd, C config) { exec("
            + argument + "); } void exec(String value) {} }")


def _observations(source, path, producer):
    direct = producer(source, path)
    dispatched = original.extract_summaries_for_file(source, path)
    return direct, dispatched


def _rules(results):
    summary = results["f"]
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert summary.source == "mechanical"
    assert all(rule.evidence_tier is EvidenceTier.HEURISTIC for rule in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


def test_original_java_api_does_not_borrow_formal_from_member_name():
    direct, dispatched = _observations(_java("config.cmd"), "C.java", original._extract_java_summaries)
    # Both authentic public APIs have been evaluated before either verdict assertion.
    for results in (direct, dispatched):
        rules = _rules(results)
        assert ("config", 1, "exec", 0) in rules
        assert all(param != "cmd" for param, _index, _sink, _arg in rules)


@pytest.mark.parametrize("argument", ["config . cmd", "config\t.\tcmd"])
def test_closed_selector_whitespace_keeps_only_receiver(argument):
    observations = _observations(_java(argument), "C.java", original._extract_java_summaries)
    for results in observations:
        rules = _rules(results)
        assert ("config", 1, "exec", 0) in rules
        assert all(param != "cmd" for param, _index, _sink, _arg in rules)


@pytest.mark.parametrize("argument", ["cmd", "cmd.cmd", "config.cmd + cmd", "cmd + config.cmd"])
def test_any_genuine_formal_occurrence_remains_evidence(argument):
    source = ("class C { String cmd; void f(C cmd, C config) { exec(" + argument
              + "); } void exec(Object value) {} }")
    observations = _observations(source, "C.java", original._extract_java_summaries)
    for results in observations:
        assert ("cmd", 0, "exec", 0) in _rules(results)


def test_js_computed_argument_and_spread_formal_remain_evidence():
    source = "function f(cmd, config) { exec(config[cmd]); exec(...cmd); }"
    direct, dispatched = _observations(source, "f.js", original._extract_js_summaries)
    for results in (direct, dispatched):
        assert ("cmd", 0, "exec", 0) in _rules(results)
        assert ("config", 1, "exec", 0) in _rules(results)


def test_js_selector_formal_is_negative_but_later_real_argument_retains_position():
    source = "function f(cmd, config) { exec(config.cmd, cmd); }"
    observations = _observations(source, "f.js", original._extract_js_summaries)
    for results in observations:
        rules = _rules(results)
        assert ("config", 1, "exec", 0) in rules
        assert ("cmd", 0, "exec", 1) in rules
        assert ("cmd", 0, "exec", 0) not in rules


def test_rust_range_endpoint_formal_remains_evidence():
    source = "fn f(cmd: usize, path: &str, start: usize) { let _ = std::fs::File::create(&path[start..cmd]); }"
    observations = _observations(source, "f.rs", original._extract_rust_summaries)
    for results in observations:
        assert ("cmd", 0, "File::create", 0) in _rules(results)


def test_php_dollar_formal_after_concatenation_remains_evidence():
    source = "<?php function f($cmd) { system('prefix' . $cmd); }"
    observations = _observations(source, "f.php", original._extract_php_summaries)
    for results in observations:
        assert ("cmd", 0, "system", 0) in _rules(results)


def test_plain_literal_approximation_is_not_newly_reinterpreted():
    observations = _observations(_java('"cmd"'), "C.java", original._extract_java_summaries)
    for results in observations:
        assert ("cmd", 0, "exec", 0) in _rules(results)


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    monkeypatch.delenv("ANALYSIS_SELECTOR_SOURCE_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_SELECTOR_SOURCE_SHA256", raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(("ANALYSIS_SELECTOR_SOURCE_ROOT", "ANALYSIS_SELECTOR_SOURCE_SHA256"), pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial selector"):
        _origin()


def test_genuine_jdk_runtime_exec_does_not_borrow_formal_from_field_selector():
    source = ("class C { String cmd; void f(String cmd, C config) "
              "throws java.io.IOException { "
              "java.lang.Runtime.getRuntime().exec(config.cmd); } }")
    direct, dispatched = _observations(source, "C.java", original._extract_java_summaries)
    for results in (direct, dispatched):
        rules = _rules(results)
        assert ("config", 1, "exec", 0) in rules
        assert all(param != "cmd" for param, _index, _sink, _arg in rules)
