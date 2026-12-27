"""A dead block cannot claim declarations outside its physical boundary rows."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import dead_scope


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(dead_scope.__file__).resolve()
    assert actual == root / "core/inventory/dead_scope.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_JS_DEAD_ROW_ROOT", "ANALYSIS_JS_DEAD_ROW_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial dead-row diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _check_origin()


@pytest.mark.parametrize("source, expected", [
    ("if (false) { function dead() {} } function live() {}\n", []),
    ("function outer(){if(false){function dead(){}}}\n", []),
    ("function live() {} if(false){function dead(){}}\n", []),
    ("if(false){\n function dead() {}\n} function live() {}\n", [(1, 2)]),
    ("function outer(){if(false){\n function dead() {}\n}}\n", [(2, 2)]),
    ("if(false){ function dead() {} }\n", [(1, 1)]),
    ("if(0){\n function dead() {}\n}\n", [(1, 3)]),
    ("/* before */ if(false){ function dead() {} } // after\n", [(1, 1)]),
    ("if(true){ function live() {} }\n", []),
], ids=["live-after", "outer-before", "sibling-before", "trim-close", "trim-both",
        "whole-single-row", "whole-multiline", "noncode-boundaries", "live-guard"])
def test_only_wholly_owned_rows_can_identify_dead_declarations(source, expected):
    # Genuine grammar-backed original API; absence of the admitted grammar
    # fails positive controls rather than skipping or fabricating a lexer.
    assert dead_scope.detect_dead_scopes("javascript", source) == expected


def test_ordinary_environment_has_no_required_diagnostic_pins(monkeypatch):
    monkeypatch.delenv("ANALYSIS_JS_DEAD_ROW_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_JS_DEAD_ROW_SHA256", raising=False)
    _check_origin()


@pytest.mark.parametrize("present", ["ANALYSIS_JS_DEAD_ROW_ROOT", "ANALYSIS_JS_DEAD_ROW_SHA256"])
def test_partial_diagnostic_pins_are_refused(monkeypatch, present):
    for key in ("ANALYSIS_JS_DEAD_ROW_ROOT", "ANALYSIS_JS_DEAD_ROW_SHA256"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(present, "partial")
    with pytest.raises(AssertionError, match="partial"):
        _check_origin()
