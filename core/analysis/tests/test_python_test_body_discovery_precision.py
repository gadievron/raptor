"""Python test evidence belongs to the actual test definition's source span."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import test_discovery as discovery
from core.audit.prep_cache import content_fingerprint


_PREFIX = "def test_clean():\n    assert clean() == 1\n\n"


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(discovery.__file__).resolve()
    assert actual == root / "core/analysis/test_discovery.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_PY_TEST_BODY_ROOT", "ANALYSIS_PY_TEST_BODY_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial Python test-body diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _check_origin()


def _suite(tmp_path, source, filename="test_owned.py"):
    target = tmp_path / "owned-target"
    tests = target / "tests"
    tests.mkdir(parents=True)
    path = tests / filename
    if filename.endswith(".py"):
        # Real source targets make valid fixtures independently executable;
        # discovery only reads them and never imports this owned project.
        (target / "app.py").write_text(
            "def clean(): return 1\ndef ghost(): return 2\ndef other(): return 3\n"
            "def late(): return 2\ndef decorate(value): return lambda function: function\n",
            encoding="utf-8",
        )
        source = "from app import clean, ghost, other, late, decorate\n" + source
    path.write_text(source, encoding="utf-8")
    return target, path


@pytest.mark.parametrize("following", [
    "def helper():\n    assert ghost() == 2\n",
    "class Helper:\n    assert ghost() == 2\n",
    "assert ghost() == 2\n",
    "@decorate(ghost())\ndef helper():\n    pass\n",
    "# def test_comment(): ghost()\n",
], ids=["sibling-helper", "following-class", "module-assertion", "helper-decorator", "comment-header"])
def test_following_source_unit_does_not_supply_test_calls_or_assertions(tmp_path, following):
    source = _PREFIX + following
    assert source.split("\n")[1] == "    assert clean() == 1"
    target, _path = _suite(tmp_path, source)
    found = discovery.discover_tests(target)
    assert "ghost" not in found
    assert "helper" not in found
    assert "comment" not in found
    case, = found["clean"]
    assert (case.test_file, case.test_function, case.target_function) == (
        "tests/test_owned.py", "test_clean", "clean",
    )
    assert case.in_test_tree is True
    assert case.assertions == ["assert clean() == 1"]
    rendered = discovery.format_tests_for_context([case], depth="full")
    assert "assert clean() == 1" in rendered
    assert "ghost" not in rendered
    assert "helper" not in rendered


def test_preceding_helper_and_sibling_test_keep_their_own_boundaries(tmp_path):
    source = ("def helper():\n    assert ghost() == 2\n\n" + _PREFIX
              + "def test_other():\n    assert other() == 3\n")
    target, _path = _suite(tmp_path, source)
    found = discovery.discover_tests(target)
    assert "ghost" not in found
    assert found["clean"][0].assertions == ["assert clean() == 1"]
    assert found["other"][0].assertions == ["assert other() == 3"]
    assert found["other"][0].test_function == "test_other"


def test_class_test_method_does_not_borrow_following_helper_method(tmp_path):
    source = ("class TestSuite:\n    def test_clean(self):\n        assert clean() == 1\n\n"
              "    def helper(self):\n        assert ghost() == 2\n")
    target, _path = _suite(tmp_path, source)
    found = discovery.discover_tests(target)
    assert "ghost" not in found
    case, = found["clean"]
    assert case.test_function == "test_clean"
    assert case.assertions == ["assert clean() == 1"]


def test_physical_lf_rows_survive_unicode_separator_in_comment(tmp_path):
    source = ("def test_clean():\n    # documentation\u2028still one Python comment row\n"
              "    assert clean() == 1\n\ndef helper():\n    assert ghost() == 2\n")
    target, _path = _suite(tmp_path, source)
    found = discovery.discover_tests(target)
    assert "ghost" not in found
    assert found["clean"][0].assertions == ["assert clean() == 1"]


def test_existing_per_body_character_cap_stays_at_5000(tmp_path):
    source = ("def test_clean():\n    assert clean() == 1\n" + "    padding = 0\n" * 400
              + "    assert late() == 2\n")
    assert source.index("assert late()") > 5000
    target, _path = _suite(tmp_path, source)
    found = discovery.discover_tests(target)
    assert "late" not in found
    assert found["clean"][0].assertions == ["assert clean() == 1"]


def test_existing_file_byte_cap_still_excludes_oversized_source(tmp_path):
    target, path = _suite(tmp_path, _PREFIX)
    path.write_bytes(_PREFIX.encode("ascii") + b"#" + b"x" * discovery._TEST_FILE_BYTE_LIMIT)
    assert path.stat().st_size > discovery._TEST_FILE_BYTE_LIMIT
    assert discovery.discover_tests(target) == {}


def test_invalid_python_retains_explicit_legacy_heuristic(tmp_path):
    # Invalid syntax has no new AST-span authority. The old best-effort
    # regex fallback remains, rather than inventing a global parse refusal.
    source = "def test_keep(\n    assert kept() == 1\n"
    target, _path = _suite(tmp_path, source)
    found = discovery.discover_tests(target)
    assert found["kept"][0].test_function == "test_keep"
    assert found["kept"][0].assertions == ["assert kept() == 1"]


def test_other_language_regex_contract_is_unchanged(tmp_path):
    source = "function test_clean(){\n assert(clean());\n}\nfunction helper(){ ghost(); }\n"
    target, _path = _suite(tmp_path, source, "owned.js")
    found = discovery.discover_tests(target)
    # This proposal does not claim JS body parsing or remove its legacy
    # heuristic call reference from the next-test-header body window.
    assert found["ghost"][0].test_function == "test_clean"


def test_owned_cache_model_fingerprint_changes_and_no_output_api_is_fresh(tmp_path):
    source = _PREFIX + "def helper():\n    assert ghost() == 2\n"
    target, path = _suite(tmp_path, source)
    # The former model fingerprint was exactly the actual file-name/bytes
    # input to this original helper. No forged or unstamped cache row is
    # treated as an admitted cache hit; integrity/signing is out of scope.
    previous_fp = content_fingerprint([("tests/test_owned.py", path.read_bytes())])
    current_fp = discovery._test_tree_fingerprint(target.resolve())
    assert current_fp != previous_fp
    found = discovery.discover_tests_cached(target, None)
    assert "ghost" not in found
    assert found["clean"][0].assertions == ["assert clean() == 1"]


def test_optional_origin_pins_absent(monkeypatch):
    monkeypatch.delenv("ANALYSIS_PY_TEST_BODY_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_PY_TEST_BODY_SHA256", raising=False)
    _check_origin()


@pytest.mark.parametrize("missing", ["ANALYSIS_PY_TEST_BODY_ROOT", "ANALYSIS_PY_TEST_BODY_SHA256"])
def test_partial_origin_pins_refuse(monkeypatch, missing):
    monkeypatch.setenv("ANALYSIS_PY_TEST_BODY_ROOT", str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv("ANALYSIS_PY_TEST_BODY_SHA256", "0" * 64)
    monkeypatch.delenv(missing)
    with pytest.raises(AssertionError, match="partial Python test-body"):
        _check_origin()
