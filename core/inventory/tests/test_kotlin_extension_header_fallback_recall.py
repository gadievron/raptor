"""Closed receiver-bearing Kotlin fallback header observations only."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch, suffix='.kt'):
    # Select the genuine pre-existing fallback lane, not a fake parser or
    # claim about installed C# grammar resources/native source execution.
    monkeypatch.setattr(extractors, '_TS_AVAILABLE', False)
    path = tmp_path / ('sample' + suffix)
    if mode == 'builder':
        path.write_text(source, encoding='utf-8')
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None and record['language'] == 'kotlin'
        return [row for row in record['items'] if row['kind'] == 'function']
    if mode == 'factory':
        return [row.to_dict() for row in extractors.extract_functions(str(path), 'kotlin', source)]
    return [row.to_dict() for row in extractors.GenericExtractor().extract(str(path), source)]




@pytest.mark.parametrize('mode', ['generic','factory','builder'])
@pytest.mark.parametrize('header', [
    'fun String.decorate(value: Int): String { return this }',
    'private fun Vec.combine(other: Vec): Vec { return this }',
    'suspend fun Receiver.touch() { }',
])
def test_original_extension_header_name_and_unknown_owner(header,mode,tmp_path,monkeypatch):
    source='// physical header follows\n'+header+'\n'
    expected='decorate' if 'decorate' in header else 'combine' if 'combine' in header else 'touch'
    rows=_rows(source,mode,tmp_path,monkeypatch)
    assert [(row['name'],row['line_start']) for row in rows] == [(expected,2)]
    row=rows[0]
    assert row['line_end'] is None and row['signature'] is None
    assert row.get('metadata') is None and 'span_hash' not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict()==row
    assert source.split('\n')[1]==header


@pytest.mark.parametrize('mode',['generic','factory','builder'])
def test_ordinary_existing_priority_and_nested_declarations(mode,tmp_path,monkeypatch):
    source=('fun before() {}\nfun String.decorate(value: Int): String { return this }\n'
            'fun after() {}\n')
    assert [(r['name'],r['line_start']) for r in _rows(source,mode,tmp_path,monkeypatch)] == [
        ('before',1),('decorate',2),('after',3)]
    # Existing bare declaration wins seen priority; no semantic overload join.
    source='fun decorate() {}\nfun String.decorate(value: Int) {}\n'
    assert [(r['name'],r['line_start']) for r in _rows(source,mode,tmp_path,monkeypatch)]==[('decorate',1)]
    source='fun outer() {\nfun String.decorate(value: Int) {}\n}\n'
    rows=_rows(source,mode,tmp_path,monkeypatch)
    assert [(r['name'],r['line_start']) for r in rows]==[('outer',1),('decorate',2)]
    assert all(r.get('metadata') is None for r in rows)


@pytest.mark.parametrize('fragment', [
    '// fun String.ghost(x: Int) {}', 'val note="fun String.ghost(x: Int) {}"',
    '/* fun String.ghost(x: Int) {} */', 'fun String.ghost(x: Int);',
    'fun String.ghost(x: Int) = x', 'fun String.ghosté(x: Int) {}',
    'fun String.ghost(x) {}', 'fun String.ghost(x: List<Int>) {}',
    'fun String?.ghost(x: Int) {}', 'fun <T> T.ghost(x: Int) {}',
    'fun pkg.String.ghost(x: Int) {}', 'String.ghost(1)',
    'fun String.ghost(x: Int = 1) {}',
])
def test_no_partial_noncode_or_unproved_header(fragment,tmp_path,monkeypatch):
    assert not any(r['name']=='ghost' for r in _rows(fragment+'\n','factory',tmp_path,monkeypatch))


@pytest.mark.parametrize('marker',['val s="""x"""','val s="$x"','/* nested /* */ */',
    '// raw \\u0061', '#unknown', 'val s="unclosed'])
def test_unsupported_source_only_declines_new_route(marker,tmp_path,monkeypatch):
    source='fun ordinary() {}\n'+marker+'\nfun String.ghost(x: Int) {}\n'
    names=[r['name'] for r in _rows(source,'factory',tmp_path,monkeypatch)]
    assert 'ordinary' in names and 'ghost' not in names


def test_backtick_neighbor_caps_and_other_languages(tmp_path,monkeypatch):
    source='fun `ordinary name`() {}\nfun String.ghost(x: Int) {}\n'
    names=[r['name'] for r in _rows(source,'factory',tmp_path,monkeypatch)]
    assert '`ordinary name`' in names and 'ghost' not in names
    source='fun String.ghost(x: Int) {}\n'
    assert extractors.GenericExtractor().extract('sample.cs',source)==[]
    assert _rows('//'+('x'*65536)+'\n'+source,'generic',tmp_path,monkeypatch)==[]
