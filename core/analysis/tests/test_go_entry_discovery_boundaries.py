"""Original discovery API controls for a closed Go test-entry source subset."""
import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import test_discovery as discovery
from core.analysis.test_discovery import discover_tests


def _origin_guard():
    path = os.environ.get("RAPTOR_GO_ENTRY_DISCOVERY_PATH")
    digest = os.environ.get("RAPTOR_GO_ENTRY_DISCOVERY_SHA256")
    if path is None and digest is None:
        return
    assert path and digest, "partial/empty discovery origin pins"
    actual = Path(discovery.__file__).resolve()
    assert actual == Path(path).resolve()
    assert hashlib.sha256(actual.read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _actual_origin():
    _origin_guard()


def _write(tmp_path, source, name="target_test.go"):
    directory = tmp_path / "tests"
    directory.mkdir(exist_ok=True)
    (directory / name).write_text(source, encoding="utf-8")
    return discovery.discover_tests(tmp_path)


def _source(header="func TestTarget(t *testing.T)", *, imports='import "testing"', body=None, prefix=""):
    if body is None:
        body = 'if Target() != 7 { t.Fatal("wrong") }'
    return (
        'package sample\n' + imports + '\n' + prefix
        + 'func Target() int { return 7 }\n'
        + header + ' {\n' + body + '\n}\n'
    )


def test_original_discover_tests_recovers_real_go_test_entry(tmp_path):
    source = _source()
    result = _write(tmp_path, source)
    assert source.count('func TestTarget(t *testing.T)') == 1
    assert source.count('func Target() int') == 1
    assert source.index('func Target() int') < source.index('func TestTarget')
    assert 'Target' in result, 'marked real Go TestTarget source entry missing Target mapping'
    cases = result['Target']
    assert len(cases) == 1
    case = cases[0]
    assert (case.test_file, case.test_function, case.target_function) == (
        'tests/target_test.go', 'TestTarget', 'Target',
    )
    assert case.in_test_tree is True
    assert 'TestTarget' not in result


@pytest.mark.parametrize('imports,qualifier', [
    ('import "testing"', 'testing'),
    ('import tt "testing"', 'tt'),
    ('import (\n "fmt"\n check "testing"\n)', 'check'),
    ('import `testing`', 'testing'),
])
def test_source_testing_import_qualifier_is_respected(tmp_path, imports, qualifier):
    source = _source(
        f'func TestTarget(t *{qualifier}.T)', imports=imports,
        body='Target()',
    )
    result = _write(tmp_path, source)
    assert len(result.get('Target', [])) == 1
    assert result['Target'][0].test_function == 'TestTarget'
    assert 'TestTarget' not in result


@pytest.mark.parametrize('name', ['TestX', 'TestTarget', 'TestCase2', 'TestZ_case'])
def test_closed_go_test_entry_names(tmp_path, name):
    result = _write(tmp_path, _source(f'func {name}(t *testing.T)', body='Target()'))
    assert len(result.get('Target', [])) == 1
    assert result['Target'][0].test_function == name
    assert name not in result


@pytest.mark.parametrize('imports,header,prefix,body', [
    ('import "testing"', 'func Testfoo(t *testing.T)', '', 'Target()'),
    ('import "testing"', 'func testAccCheckTarget(t *testing.T)', '', 'Target()'),
    ('import "testing"', 'func TestTarget(t testing.T)', '', 'Target()'),
    ('import "testing"', 'func TestTarget(t *testing.B)', '', 'Target()'),
    ('import "testing"', 'func TestTarget(t *testing.T, other int)', '', 'Target()'),
    ('import "testing"', 'func TestTarget(t *testing.T) bool', '', 'Target(); return true'),
    ('import "testing"', 'func TestTarget[T any](t *testing.T)', '', 'Target()'),
    ('import "testing"', 'func (r Receiver) TestTarget(t *testing.T)', 'type Receiver struct{}\n', 'Target()'),
    ('import testing "example.test/fake"', 'func TestTarget(t *testing.T)', '', 'Target()'),
    ('import . "testing"', 'func TestTarget(t *T)', '', 'Target()'),
    ('', 'func TestTarget(t *testing.T)', '', 'Target()'),
    ('import tt "testing"', 'func TestTarget(t *testing.T)', '', 'Target()'),
    ('import "testing"', 'func TestTarget(t *testing.T)', 'type testing struct{}\n', 'Target()'),
])
def test_unproved_signature_or_namespace_does_not_create_new_entry(tmp_path, imports, header, prefix, body):
    result = _write(tmp_path, _source(header, imports=imports, prefix=prefix, body=body))
    assert 'Target' not in result
    assert 'TestTarget' not in result


@pytest.mark.parametrize('filename', ['target.go', 'test_target.go'])
def test_non_go_test_file_name_does_not_gain_entry_authority(tmp_path, filename):
    result = _write(tmp_path, _source(), filename)
    assert 'Target' not in result


@pytest.mark.parametrize('literal', [
    'var documentation = `func TestGhost(t *testing.T) { Ghost() }`\n',
    '// func TestGhost(t *testing.T) { Ghost() }\n',
    '/* func TestGhost(t *testing.T) { Ghost() } */\n',
])
def test_literals_and_comments_cannot_open_go_entries(tmp_path, literal):
    source = _source(prefix=literal, body='Target()')
    result = _write(tmp_path, source)
    assert len(result.get('Target', [])) == 1
    assert 'Ghost' not in result
    assert 'TestGhost' not in result


def test_new_entry_body_closes_before_following_helper(tmp_path):
    source = _source(body='Target()') + 'func helper() { FollowingOnly() }\n'
    result = _write(tmp_path, source)
    assert len(result.get('Target', [])) == 1
    assert 'FollowingOnly' not in result


def test_body_literals_do_not_manufacture_targets_or_assertions(tmp_path):
    source = _source(body=(
        'documentation := `Ghost()\nassert Forged()\n`\n'
        '_ = documentation\nTarget()\n'
    ))
    result = _write(tmp_path, source)
    assert len(result.get('Target', [])) == 1
    assert 'Ghost' not in result
    assert 'Forged' not in result
    assert result['Target'][0].assertions == []


def test_table_test_nested_braces_remain_inside_one_entry(tmp_path):
    source = _source(body=(
        'cases := []struct{ want int }{{7}, {7}}\n'
        'for _, item := range cases {\n'
        ' t.Run("case", func(t *testing.T) {\n'
        '  if Target() != item.want { t.Fatal("wrong") }\n'
        ' })\n}\n'
    ))
    result = _write(tmp_path, source)
    assert len(result.get('Target', [])) == 1
    assert result['Target'][0].test_function == 'TestTarget'


def test_legacy_lowercase_go_heuristic_is_preserved(tmp_path):
    source = _source('func test_target(t *testing.T)', body='assert.Equal(t, 7, target())')
    result = _write(tmp_path, source)
    assert len(result.get('target', [])) == 1
    assert result['target'][0].test_function == 'test_target'


def test_existing_python_naming_and_literal_controls_stay_available(tmp_path):
    source = 'def test_target():\n    text = "Ghost()"\n    assert target() == 7\n'
    result = _write(tmp_path, source, 'test_target.py')
    assert len(result.get('target', [])) == 1
    assert 'Ghost' not in result
    assert result['target'][0].assertions == ['assert target() == 7']


def test_unclosed_lexical_input_does_not_gain_new_entry(tmp_path):
    result = _write(tmp_path, _source() + '/* unclosed')
    assert 'Target' not in result


def test_overlong_entry_refuses_new_target_mapping(tmp_path):
    result = _write(tmp_path, _source(body='Target()\n' + '_ = 1\n' * 900))
    assert 'Target' not in result


def test_cached_original_api_preserves_recovered_case(tmp_path):
    directory = tmp_path / 'repo'
    directory.mkdir()
    _write(directory, _source(body='Target()'))
    first = discovery.discover_tests_cached(directory, out_dir=tmp_path / 'cache')
    second = discovery.discover_tests_cached(directory, out_dir=tmp_path / 'cache')
    assert first == second
    assert len(second.get('Target', [])) == 1


def test_optional_origin_pins_absent(monkeypatch):
    monkeypatch.delenv('RAPTOR_GO_ENTRY_DISCOVERY_PATH', raising=False)
    monkeypatch.delenv('RAPTOR_GO_ENTRY_DISCOVERY_SHA256', raising=False)
    _origin_guard()


@pytest.mark.parametrize('path,digest', [('', None), (None, ''), ('', ''), ('/tmp/unproved', None)])
def test_partial_or_empty_origin_pins_refuse(monkeypatch, path, digest):
    for key, value in [('RAPTOR_GO_ENTRY_DISCOVERY_PATH', path), ('RAPTOR_GO_ENTRY_DISCOVERY_SHA256', digest)]:
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match='partial/empty'):
        _origin_guard()


def _discover(tmp_path, header):
    tests = tmp_path / "tests"
    tests.mkdir()
    source = ('package sample\nimport "testing"\n'
              'func Target() int { return 7 }\n' + header
              + '\n Target()\n}\n')
    (tests / "target_test.go").write_text(source, encoding="utf-8")
    return discover_tests(tmp_path)


@pytest.mark.parametrize("header", [
    "func TestTarget\n(t *testing.T) {",
    "func TestTarget(t *testing.T)\n{",
    "func TestTarget(t *testing.T\n) {",
    "func TestTarget(t *testing\n.T) {",
    "func TestTarget(t *testing.\nT) {",
    "func TestTarget(t\n*testing.T) {",
    "func TestTarget(\nt *testing.T) {",
    "func\nTestTarget(t *testing.T) {",
    "func TestTarget/* layout\ncomment */(t *testing.T) {",
    "func TestTarget(t *testing.T)/* layout\ncomment */{",
])
def test_multiline_header_does_not_gain_new_entry_authority(tmp_path, header):
    # Some layouts are invalid under Go semicolon insertion; other layouts
    # can be valid Go. All are outside this closed single-physical-row route.
    found = _discover(tmp_path, header)
    assert "Target" not in found
    assert "TestTarget" not in found


@pytest.mark.parametrize("header", [
    "func TestTarget(t *testing.T) {",
    "func\tTestTarget\t(\tt\t*\ttesting\t.\tT\t)\t{",
    "func /* same row */ TestTarget /* same row */ (t *testing.T) /* same row */ {",
])
def test_same_row_horizontal_layout_keeps_original_api_positive(tmp_path, header):
    found = _discover(tmp_path, header)
    assert len(found.get("Target", [])) == 1
    assert found["Target"][0].test_function == "TestTarget"
    assert "TestTarget" not in found


@pytest.mark.parametrize("unit", ["/* ", '\\" ', "\\' "])
def test_unterminated_token_ends_the_lexical_scan(monkeypatch, unit):
    """The scan-restart census pins ``_GO_DISCOVERY_TOKEN`` for this reason.

    A failed ``/*`` or quote alternative has read up to the rest of the text,
    and the pattern then accepts the opener as a one-character token. Going on
    would repeat that read at every later opener, so the first one must end
    the scan whatever number of openers follows.
    """
    pattern = discovery._GO_DISCOVERY_TOKEN
    consumed = []

    class Counting:
        @staticmethod
        def finditer(source):
            for match in pattern.finditer(source):
                consumed.append(match.group())
                yield match

    monkeypatch.setattr(discovery, "_GO_DISCOVERY_TOKEN", Counting)
    opener = unit.strip().lstrip("\\")
    counts = []
    for repeats in (10, 1000):
        consumed.clear()
        # The first opener is bare; escaped quotes after it cannot close it.
        source = "package sample " + opener + " " + unit * repeats
        assert discovery._go_discovery_view(source) is None
        assert consumed[-1] == opener[0]
        counts.append(len(consumed))
    assert counts == [3, 3]
