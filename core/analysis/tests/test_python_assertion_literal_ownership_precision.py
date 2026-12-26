"""Python source assertions belong to code, not literal prose in a test body."""
import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import test_discovery as original

_PINS = ("ANALYSIS_PY_ASSERT_ROOT", "ANALYSIS_PY_ASSERT_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/test_discovery.py"
    values = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in values):
        assert all(values), "partial Python assertion diagnostic pins"
        assert Path(values[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == values[1]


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
    # This original seam immediately delegates to fresh discovery; no key,
    # prep-cache loader, MAC writer or persisted hit is invoked.
    no_cache = original.discover_tests_cached(root, out_dir=None)
    formatted = original.format_tests_for_context(direct.get("contract", []), depth="oneline")
    return direct, no_cache, formatted, path.read_text(encoding="utf-8")


@pytest.mark.parametrize("literal", [
    "    note = '''\nassert fabricated(123) == 9\n'''\n",
    '    note = """\nassert fabricated(123) == 9\n"""\n',
    "    note = r'''\nassert fabricated(123) == 9\n'''\n",
    "    note = b'''\nassert fabricated(123) == 9\n'''\n",
    "    '''\nassert fabricated(123) == 9\n'''\n",
    "    note = f'''\nassert fabricated(123) == 9\n'''\n",
    "    note = '''é\nassert fabricated(123) == 9\n'''\n",
], ids=["triple-single", "triple-double", "raw", "bytes", "docstring", "f-string", "utf8"])
def test_literal_assertion_prose_is_not_an_executable_postcondition(tmp_path, literal):
    source = "def test_contract():\n" + literal + "    assert real_target(2) == 2\n"
    direct, no_cache, formatted, unchanged = _observe(tmp_path, source)
    # Both original discovery APIs and the context formatter ran before verdicts.
    assert direct == no_cache
    case, = direct["contract"]
    assert case.test_file == "tests/test_contract.py"
    assert case.test_function == "test_contract"
    assert case.target_function == "contract" and case.in_test_tree is True
    assert case.assertions == ["assert real_target(2) == 2"]
    assert formatted == "1 test(s) found (1 assertions total)."
    # Complete Python lexical ownership excludes literal call-looking prose.
    assert "fabricated" not in direct and "real_target" in direct
    assert unchanged == source


@pytest.mark.parametrize("statement", [
    '    assert real_target(2) == "assert fabricated(123)"\n',
    "    assert real_target(2) == 2  # explanatory assertion text\n",
    "    assert real_target(2) == 2\n    assert other_target(3) == 3\n",
], ids=["quoted-argument", "trailing-comment", "two-real-statements"])
def test_real_assertion_text_is_preserved_verbatim(tmp_path, statement):
    source = "def test_contract():\n" + statement
    direct, no_cache, _, unchanged = _observe(tmp_path, source)
    assert direct == no_cache
    case, = direct["contract"]
    assert case.assertions == [line.strip() for line in statement.splitlines()]
    assert unchanged == source


def test_real_assertion_method_keeps_its_original_line(tmp_path):
    source = ("class TestContract:\n"
              "    def test_contract(self):\n"
              "        note = '''\n"
              "self.assertEqual(fabricated(123), 9)\n"
              "'''\n"
              "        self.assertEqual(real_target(2), 2)\n")
    direct, no_cache, formatted, unchanged = _observe(tmp_path, source)
    assert direct == no_cache
    case, = direct["contract"]
    assert case.assertions == ["self.assertEqual(real_target(2), 2)"]
    assert formatted == "1 test(s) found (1 assertions total)."
    assert unchanged == source


@pytest.mark.parametrize("suffix", ["", ".js"], ids=["legacy-default", "non-python"])
def test_other_language_and_private_legacy_views_remain_unchanged(suffix):
    body = "note = '''\nassert fabricated(123) == 9\n'''\n"
    actual = (original._extract_assertions(body) if not suffix
              else original._extract_assertions(body, file_suffix=suffix))
    assert actual == ["assert fabricated(123) == 9"]


def test_incomplete_python_literal_keeps_the_legacy_unknown_view():
    # Public bounded body slices may end inside a string. This is a refusal
    # control, not a valid-program defect or a promise to close that old gap.
    body = "def test_contract():\n    note = '''\nassert fabricated(123) == 9\n"
    assert original._extract_assertions(body, file_suffix=".py") == ["assert fabricated(123) == 9"]


def test_ordinary_without_optional_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("values", [
    ("/tmp/unused", None), (None, "0" * 64), ("", "0" * 64), ("/tmp/unused", ""),
])
def test_partial_or_empty_diagnostic_pins_are_refused(monkeypatch, values):
    for key, value in zip(_PINS, values):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial"):
        _origin()


def _valid_pins(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest())


def test_complete_actual_pins_are_accepted(monkeypatch):
    _valid_pins(monkeypatch)
    _origin()


def test_complete_wrong_hash_is_refused(monkeypatch):
    _valid_pins(monkeypatch)
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()


def test_malformed_python_token_stream_retains_the_whole_legacy_view():
    # This is an unknown-input policy control, not an observed tokenizer
    # failure: runtimes may raise TokenError or emit ERRORTOKEN for it.
    body = "def test_contract():\n    bad = '\n    note = '''\nassert fabricated(123) == 9\n'''\n"
    legacy = original._extract_assertions(body)
    python_view = original._extract_assertions(body, file_suffix=".py")
    assert legacy == ["assert fabricated(123) == 9"]
    assert python_view == legacy
