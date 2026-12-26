"""Whole literal tokens, rather than quoted endpoints, establish PHP wiring."""
import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import script_handler as handler

_PINS = ("ANALYSIS_PHP_INCLUDE_TOKEN_ROOT", "ANALYSIS_PHP_INCLUDE_TOKEN_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(handler.__file__).resolve()
    assert actual == root / "core/inventory/script_handler.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial PHP include-token diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _classify_and_stamp(expression):
    source = "<?php\ninclude (" + expression + ");\n"
    items = [{"name": "interstitial:1", "kind": "interstitial",
              "line_start": 1, "line_end": 2, "checked_by": []}]
    classified = handler._classify_include_argument(expression)
    direct = handler._php_interstitial_is_handler(source)
    routed = handler._interstitial_is_handler("php", source)
    stamped = handler.stamp_script_handler_items(items, "php", source)
    value = handler.script_handler_stamp(items[0])
    # Compute each original API result before behavior assertions, including
    # the real public stamp writer and its reader, without an inventory build.
    return classified, direct, routed, stamped, value, items


@pytest.mark.parametrize("expression", [
    "'a' ? $_GET['page'] : 'fallback.php'",
    "'a' ? getenv('PAGE') : 'fallback.php'",
    '"a" ? getenv("PAGE") : "fallback.php"',
    "'yes' ? 'first.php' : 'last.php'",
], ids=["request-ternary", "environment-ternary", "double-quote-ternary", "static-conditional-syntax"])
def test_quoted_endpoints_do_not_prove_a_literal_include_operand(expression):
    classified, direct, routed, stamped, value, items = _classify_and_stamp(expression)
    assert classified == handler.IncludeClassification("dynamic")
    assert direct is True and routed is True
    assert stamped is True and value is True
    assert items == [{"name": "interstitial:1", "kind": "interstitial",
                      "line_start": 1, "line_end": 2, "checked_by": [],
                      "script_handler": True}]


@pytest.mark.parametrize("expression,expected_path", [
    ("'dir/page.php'", "dir/page.php"),
    ('"dir/page.php"', "dir/page.php"),
    (r"'dir/it\'s.php'", "dir/it's.php"),
    (r'"dir/quote\".php"', 'dir/quote".php'),
    (r'"dir/\$name.php"', "dir/$name.php"),
    ("'$name.php'", "$name.php"),
    ("'dir/' . 'page.php'", "dir/page.php"),
])
def test_complete_literals_escapes_and_dot_concatenation_remain_wiring(expression, expected_path):
    classified, direct, routed, stamped, value, _ = _classify_and_stamp(expression)
    assert classified == handler.IncludeClassification("literal", literal_tail=expected_path)
    assert direct is False and routed is False
    assert stamped is True and value is False


@pytest.mark.parametrize("expression", [
    '"dir/$page.php"',
    r'"dir/\\$page.php"',
    '"dir/{$row[\'key\']}.php"',
])
def test_existing_interpolation_remains_dynamic_with_its_literal_tail(expression):
    classified, direct, routed, stamped, value, _ = _classify_and_stamp(expression)
    assert classified.shape == "dynamic"
    assert classified.literal_tail == ".php"
    assert direct is True and routed is True
    assert stamped is True and value is True


@pytest.mark.parametrize("expression", ["'unterminated", '"unterminated', "('x'"])
def test_unknown_malformed_argument_stays_dynamic(expression):
    assert handler._classify_include_argument(expression).shape == "dynamic"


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
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(handler.__file__).read_bytes()).hexdigest())
    _origin()


def test_origin_complete_wrong_hash_is_refused(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
