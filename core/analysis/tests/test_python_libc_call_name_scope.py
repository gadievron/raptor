"""Preserve ordinary Python calls that share libc helper names."""

import pytest
from core.analysis.test_discovery import discover_tests, _infer_target_functions


@pytest.mark.parametrize("name", [
    "free", "malloc", "calloc", "memset", "memcpy", "strlen", "strcmp",
    "printf", "fprintf", "snprintf",
])
def test_original_discovery_retains_project_body_call(tmp_path, name):
    tests = tmp_path / "tests"
    tests.mkdir()
    source = ("def " + name + "():\n    return 7\n\n"
              "def test_probe():\n    assert " + name + "() == 7\n")
    (tests / "test_probe.py").write_text(source, encoding="utf-8")
    found = discover_tests(tmp_path)
    assert "probe" in found
    assert name in found, "ordinary project body call lost to foreign libc noise"
    case, = found[name]
    assert (case.test_file, case.test_function, case.target_function,
            case.in_test_tree) == ("tests/test_probe.py", "test_probe", name, True)
    assert case.assertions == ["assert " + name + "() == 7"]


def test_noncode_libc_spelling_does_not_create_body_call(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_probe.py").write_text(
        'def test_probe():\n    text = "malloc()"\n    # free()\n    assert target()\n',
        encoding="utf-8",
    )
    found = discover_tests(tmp_path)
    assert "target" in found
    assert "malloc" not in found
    assert "free" not in found


@pytest.mark.parametrize("suffix", [".c", ".cc", ".cpp", ".cxx", ".js", ".php", ""])
def test_other_language_and_legacy_noise_views_are_unchanged(suffix):
    targets = _infer_target_functions(
        "test_probe", "void test_probe() { malloc(); free(); target(); }", suffix,
    )
    assert "target" in targets
    assert "malloc" not in targets
    assert "free" not in targets


def test_python_builtin_and_assertion_noise_remains_filtered():
    targets = _infer_target_functions(
        "test_probe", "def test_probe():\n    print(len(value))\n    assert target()\n", ".py",
    )
    assert "target" in targets
    assert "print" not in targets
    assert "len" not in targets


def test_php_noise_scope_positive_neighbor_remains_python_project_call():
    targets = _infer_target_functions("test_probe", "def test_probe():\n    assert count()\n", ".py")
    assert "count" in targets
    assert "count" not in _infer_target_functions("testProbe", "function testProbe() { count(); }", ".php")
