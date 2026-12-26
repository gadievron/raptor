"""Python assertion prefixes must denote a complete recognized name."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import test_discovery as original

_PINS = ("ANALYSIS_ASSERT_NAME_ROOT", "ANALYSIS_ASSERT_NAME_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/test_discovery.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial assertion-name pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _observe(tmp_path, source):
    root = tmp_path / "owned-repo"
    tests = root / "tests"
    tests.mkdir(parents=True)
    path = tests / "test_contract.py"
    path.write_text(source, encoding="utf-8")
    direct = original.discover_tests(root)
    fresh = original.discover_tests_cached(root, out_dir=None)
    cases = direct.get("contract", [])
    formatted = original.format_tests_for_context(cases, depth="oneline")
    return direct, fresh, formatted, path.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["asserted", "assertion_text", "assertive", "assert_thing", "assertTrueish", "assertEqual_extra"], ids=["asserted", "assertion-text", "assertive", "underscore", "compound-prefix", "compound-underscore"])
def test_identifier_assignment_is_not_an_assertion(tmp_path, name):
    source = f"def test_contract():\n    {name} = False\n    contract()\n"
    direct, fresh, formatted, unchanged = _observe(tmp_path, source)
    assert direct == fresh
    case, = direct["contract"]
    assert case.test_file == "tests/test_contract.py"
    assert case.test_function == "test_contract" and case.target_function == "contract"
    assert case.in_test_tree is True
    assert case.assertions == []
    assert formatted == "1 test(s) found (0 assertions total)."
    assert unchanged == source


@pytest.mark.parametrize("statement", ["assert contract() == 1", "assert(contract() == 1)", "assertTrue(contract())", "assertEqual(contract(), 1)", "assertContains(contract(), 'x')", "expect(contract())"], ids=["bare-assert", "parenthesized-assert", "assert-true-call", "assert-equal-call", "assert-contains-call", "expect-call"])
def test_recognized_assertion_statement_keeps_original_text(tmp_path, statement):
    source = f"def test_contract():\n    {statement}\n"
    direct, fresh, formatted, unchanged = _observe(tmp_path, source)
    assert direct == fresh
    case, = direct["contract"]
    assert case.assertions == [statement]
    assert formatted == "1 test(s) found (1 assertions total)."
    assert unchanged == source


def test_self_assert_method_and_nearby_assignment_keep_distinct_roles(tmp_path):
    source = ("class TestContract:\n"
              "    def test_contract(self):\n"
              "        assertion_text = False\n"
              "        self.assertEqual(contract(), 1)\n")
    direct, fresh, formatted, unchanged = _observe(tmp_path, source)
    assert direct == fresh
    case, = direct["contract"]
    assert case.assertions == ["self.assertEqual(contract(), 1)"]
    assert formatted == "1 test(s) found (1 assertions total)."
    assert unchanged == source


def test_identifier_lines_do_not_consume_ten_assertion_cap(tmp_path):
    source = ("def test_contract():\n" + "    asserted = False\n" * 12
              + "    assert contract() == 1\n")
    direct, fresh, formatted, unchanged = _observe(tmp_path, source)
    assert direct == fresh
    case, = direct["contract"]
    assert case.assertions == ["assert contract() == 1"]
    assert formatted == "1 test(s) found (1 assertions total)."
    assert unchanged == source


@pytest.mark.parametrize("suffix", ["", ".js"], ids=["legacy-default", "non-python"])
def test_default_and_non_python_legacy_views_stay_unchanged(suffix):
    body = "asserted = False\n"
    actual = original._extract_assertions(body, file_suffix=suffix)
    assert actual == ["asserted = False"]


def test_unknown_python_token_stream_retains_legacy_view():
    body = "asserted = False\n(\n"
    legacy = original._extract_assertions(body)
    python = original._extract_assertions(body, file_suffix=".py")
    assert legacy == python == ["asserted = False"]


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
    with pytest.raises(AssertionError, match="partial assertion-name"):
        _origin()


def test_complete_actual_pins_are_accepted(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest())
    _origin()


def test_complete_wrong_sha_refuses(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
