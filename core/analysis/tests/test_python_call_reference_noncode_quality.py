"""Python test call-reference targets require source code ownership."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import test_discovery as original

_PINS = ("ANALYSIS_CALLREF_ROOT", "ANALYSIS_CALLREF_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/test_discovery.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial call-reference pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _observe(tmp_path, body):
    root = tmp_path / "owned-repo"
    directory = root / "tests"
    directory.mkdir(parents=True)
    path = directory / "test_behavior.py"
    source = "def test_behavior():\n" + body
    path.write_text(source, encoding="utf-8")
    direct = original.discover_tests(root)
    fresh = original.discover_tests_cached(root, out_dir=None)
    formatted = original.format_tests_for_context(direct.get("behavior", []), depth="oneline")
    return direct, fresh, formatted, source, path.read_text(encoding="utf-8")


@pytest.mark.parametrize("body", [
    "    note = 'danger()'\n    assert note\n",
    '    note = "danger()"\n    assert note\n',
    "    note = r'danger()'\n    assert note\n",
    "    # danger()\n    note = True\n    assert note\n",
    '    """danger()"""\n    note = True\n    assert note\n',
    '    note = f"danger() {1}"\n    assert note\n',
], ids=["single", "double", "raw", "comment", "docstring", "fstring-middle"])
def test_noncode_call_spelling_is_not_a_target(tmp_path, body):
    direct, fresh, formatted, source, unchanged = _observe(tmp_path, body)
    assert direct == fresh
    assert set(direct) == {"behavior"}
    case, = direct["behavior"]
    assert case.test_file == "tests/test_behavior.py" and case.test_function == "test_behavior"
    assert case.target_function == "behavior" and case.in_test_tree is True
    assert case.assertions == ["assert note"]
    assert formatted == "1 test(s) found (1 assertions total)."
    assert unchanged == source


@pytest.mark.parametrize("body", [
    "    note = real_target('danger()')\n    assert note\n",
    '    note = f"danger() {real_target()}"\n    assert note\n',
], ids=["code-with-literal-argument", "fstring-expression"])
def test_real_code_call_remains_a_target(tmp_path, body):
    direct, fresh, formatted, source, unchanged = _observe(tmp_path, body)
    assert direct == fresh
    assert set(direct) == {"behavior", "real_target"}
    case, = direct["real_target"]
    assert case.test_function == "test_behavior" and case.target_function == "real_target"
    assert case.assertions == ["assert note"] and case.in_test_tree is True
    assert formatted == "1 test(s) found (1 assertions total)."
    assert unchanged == source


def test_literal_names_do_not_starve_five_target_limit(tmp_path):
    body = ("    note = 'fakeone() faketwo() fakethree() fakefour() fakefive()'\n"
            "    realone()\n    realtwo()\n    realthree()\n    realfour()\n    realfive()\n"
            "    assert True\n")
    direct, fresh, formatted, source, unchanged = _observe(tmp_path, body)
    assert direct == fresh
    assert set(direct) == {"behavior", "realone", "realtwo", "realthree", "realfour"}
    assert all(cases[0].assertions == ["assert True"] for cases in direct.values())
    assert formatted == "1 test(s) found (1 assertions total)."
    assert unchanged == source


def test_original_noise_and_naming_heuristics_are_preserved():
    result = original._infer_target_functions("test_behavior_success", "print(value)\nreal_target()\nlen(value)\n", ".py")
    assert result == ["behavior", "real_target"]


@pytest.mark.parametrize("suffix", ["", ".js"], ids=["legacy-default", "non-python"])
def test_non_python_and_default_keep_legacy_call_reference_view(suffix):
    actual = original._infer_target_functions("test_behavior", "note = 'danger()'\n", suffix)
    assert actual == ["behavior", "danger"]


def test_unknown_python_token_stream_retains_whole_legacy_view():
    body = "note = 'danger()'\n(\n"
    legacy = original._infer_target_functions("test_behavior", body)
    python = original._infer_target_functions("test_behavior", body, ".py")
    assert python == legacy == ["behavior", "danger"]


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
    with pytest.raises(AssertionError, match="partial call-reference"):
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
