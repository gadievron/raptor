"""Discover supported ordinary Go test entries through the public source API."""

import pytest

from core.analysis.test_discovery import discover_tests


def _discover(tmp_path, source):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "target_test.go").write_text(source, encoding="utf-8")
    return discover_tests(tmp_path)


@pytest.mark.parametrize("name", ["TestTarget", "TestBoundary", "TestTargetSuccess"])
def test_ordinary_go_test_entry_retains_real_called_target(tmp_path, name):
    source = (
        'package sample\nimport "testing"\n'
        f'func {name}(t *testing.T) {{\n'
        ' if Target() != 7 { t.Fatal("wrong") }\n}\n'
    )
    found = _discover(tmp_path, source)
    assert "Target" in found
    assert [(case.test_function, case.target_function, case.test_file, case.in_test_tree)
            for case in found["Target"]] == [(name, "Target", "tests/target_test.go", True)]
    assert name not in found


@pytest.mark.parametrize("header", [
    "func testAccCheckTarget(t *testing.T)",
    "func Testtarget(t *testing.T)",
    "func (receiver Example) TestTarget(t *testing.T)",
    "func TestTarget()",
    "func TestTarget(t int)",
])
def test_helpers_and_non_entry_signatures_gain_no_test_mapping(tmp_path, header):
    source = 'package sample\nimport "testing"\n' + header + ' { Target() }\n'
    assert "Target" not in _discover(tmp_path, source)


def test_go_entry_does_not_borrow_following_helper_or_literal_calls(tmp_path):
    source = (
        'package sample\nimport "testing"\n'
        'func TestTarget(t *testing.T) {\n'
        ' Target()\n text := "Ghost()"\n _ = text\n}\n'
        'func helper() { Unrelated() }\n'
    )
    found = _discover(tmp_path, source)
    assert "Target" in found
    assert "TestTarget" not in found
    assert "Ghost" not in found
    assert "Unrelated" not in found


@pytest.mark.parametrize("noncode", [
    '// func TestGhost(t *testing.T) { Ghost() }\n',
    '/* func TestGhost(t *testing.T) { Ghost() } */\n',
    'var text = `func TestGhost(t *testing.T) { Ghost() }`\n',
])
def test_noncode_go_entry_spellings_gain_no_authority(tmp_path, noncode):
    source = 'package sample\nimport "testing"\n' + noncode
    assert "Ghost" not in _discover(tmp_path, source)
