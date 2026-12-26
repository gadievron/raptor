"""Keep Python declaration expressions out of test-body call associations."""

import pytest

from core.analysis.test_discovery import (
    _extract_test_functions,
    _infer_target_functions,
    discover_tests,
)


def _discover(tmp_path, source):
    root = tmp_path / "tests"
    root.mkdir()
    (root / "test_probe.py").write_text(source, encoding="utf-8")
    return discover_tests(tmp_path)


def test_signature_default_is_not_a_test_body_call(tmp_path):
    source = (
        "def setup_only():\n    return 7\n\n"
        "def target():\n    return True\n\n"
        "def test_probe(value=setup_only()):\n    assert target()\n"
    )
    found = _discover(tmp_path, source)
    assert "target" in found
    case, = found["target"]
    assert (case.test_file, case.test_function, case.target_function,
            case.in_test_tree) == ("tests/test_probe.py", "test_probe", "target", True)
    assert case.assertions == ["assert target()"]
    assert "probe" in found
    assert "setup_only" not in found, "signature-only call attributed to test body"


@pytest.mark.parametrize("header", [
    "def test_probe(value=setup_only()):",
    "def test_probe(value: setup_only()):",
    "def test_probe() -> setup_only():",
    "def test_probe() -> lambda: setup_only():",
    "def test_probe(\n    value=setup_only(),\n):",
    "def test_probe(value={'key': setup_only()}):",
    "def test_probe(value=(lambda: setup_only())):",
    "async def test_probe(value=setup_only()):",
    "def test_probe(é=setup_only()):",
])
def test_header_calls_do_not_become_body_targets(tmp_path, header):
    found = _discover(tmp_path, header + "\n    assert target()\n")
    assert "target" in found
    assert "setup_only" not in found


@pytest.mark.parametrize("source", [
    "def test_probe(value=setup_only()):\n    assert setup_only()\n",
    "def test_probe() -> setup_only():\n    assert setup_only()\n",
    "def test_probe() -> lambda: setup_only():\n    assert setup_only()\n",
    "def test_probe(value=(lambda: setup_only())): assert setup_only()\n",
])
def test_actual_body_call_with_same_name_is_retained(tmp_path, source):
    found = _discover(tmp_path, source)
    assert [case.test_function for case in found["setup_only"]] == ["test_probe"]


def test_header_calls_cannot_evict_body_calls_from_target_cap(tmp_path):
    source = (
        "def test_probe(a=header_one(), b=header_two(), c=header_three(), "
        "d=header_four(), e=header_five()):\n    assert target()\n"
    )
    found = _discover(tmp_path, source)
    assert "target" in found
    assert all(name not in found for name in (
        "header_one", "header_two", "header_three", "header_four", "header_five",
    ))


def test_closed_header_is_excluded_even_when_body_window_is_truncated(tmp_path):
    source = ("def test_probe(value=setup_only()):\n    assert target()\n"
              "    text = '" + "x" * 6000 + "'\n")
    found = _discover(tmp_path, source)
    assert "target" in found
    assert "setup_only" not in found


def test_raw_extraction_header_and_assertions_keep_their_contract(tmp_path):
    source = "def test_probe(value=setup_only()):\n    assert target()\n"
    extracted = _extract_test_functions(source, ".py")
    assert extracted == [("test_probe", source)]
    found = _discover(tmp_path, source)
    assert found["target"][0].assertions == ["assert target()"]


@pytest.mark.parametrize("body", [
    "def test_probe(value=setup_only()",
    "def test_probe(value=setup_only()):" + " " * 5000,
    "def test_probe(value=setup_only()):\r\n    target()\r\n",
])
def test_unsupported_header_views_keep_the_existing_inference(body):
    assert "setup_only" in _infer_target_functions("test_probe", body, ".py")


def test_nonpython_call_reference_behavior_is_unchanged():
    body = "function test_probe(value=setup_only()) { target(); }"
    targets = _infer_target_functions("test_probe", body, ".js")
    assert "setup_only" in targets
    assert "target" in targets
