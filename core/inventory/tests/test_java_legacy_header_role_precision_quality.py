"""Java regex fallback rejects nonmethod headers; no compiler/target execution."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors
from core.inventory import builder


@pytest.fixture(autouse=True)
def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in ("ANALYSIS_JAVA_HEADER_ROOT", "ANALYSIS_JAVA_HEADER_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial Java header diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _rows(source, mode, tmp_path, monkeypatch):
    if mode == 'direct':
        return [item.to_dict() for item in extractors.JavaExtractor().extract('Sample.java', source)]
    monkeypatch.setattr(extractors, '_TS_AVAILABLE', False)
    if mode == 'factory':
        return [item.to_dict() for item in extractors.extract_functions('Sample.java', 'java', source)]
    path = tmp_path / 'Sample.java'
    path.write_text(source)
    record = builder._process_single_file(path, tmp_path, [], skip_generated=False)
    assert record is not None and record['language'] == 'java'
    return [item for item in record['items'] if item['kind'] == 'function']


@pytest.mark.parametrize('mode', ['direct', 'factory', 'builder'])
@pytest.mark.parametrize('modifier', ['public', 'private', 'protected'])
def test_indented_constructor_is_not_a_method_returning_a_modifier(modifier, mode, tmp_path, monkeypatch):
    source = ('class Worker {\n    ' + modifier + ' Worker() {}\n'
              '    public int ordinary(int value) { return value; }\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('ordinary', 3)]


@pytest.mark.parametrize('mode', ['direct', 'factory', 'builder'])
def test_top_level_record_header_does_not_invent_a_function(mode, tmp_path, monkeypatch):
    source = ('public record Pair(int value) {}\n'
              'class Worker {\n public Pair make(int value) { return new Pair(value); }\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('make', 3)]


@pytest.mark.parametrize('mode', ['direct', 'factory', 'builder'])
def test_authentic_user_return_types_and_dollar_methods_are_preserved(mode, tmp_path, monkeypatch):
    source = ('class Record {}\nclass Worker {\n'
              ' public Record make() { return new Record(); }\n'
              ' public int $work(int value) { return value; }\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('make', 3), ('$work', 4)]


@pytest.mark.parametrize('mode', ['direct', 'factory', 'builder'])
def test_legacy_record_type_return_remains_a_method_inside_class(mode, tmp_path, monkeypatch):
    # Legal ordinary type spelling at Java 11 source level. This regex API has
    # no language-version input: do not infer modern record-keyword authority.
    source = ('class record {}\nclass Worker {\n'
              ' public record make() { return null; }\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('make', 3)]


@pytest.mark.parametrize('mode', ['direct', 'factory', 'builder'])
def test_nested_record_retains_unqualified_legacy_row_contract(mode, tmp_path, monkeypatch):
    # Valid nested record source. The new veto proves only top-level headers;
    # this inherited approximate row is preserved, not certified a method.
    source = ('class Holder {\n public record Pair(int value) {}\n'
              ' public int ordinary(int value) { return value; }\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('Pair', 2), ('ordinary', 3)]
