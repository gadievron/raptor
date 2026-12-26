"""Closed block-comment token layout in original JS/TS fallback APIs."""
from pathlib import Path
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _original_fallback(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    assert Path(extractors.__file__).resolve() == root / 'core/inventory/extractors.py'
    monkeypatch.setattr(extractors, '_TS_AVAILABLE', False)


def _rows(source, mode, tmp_path, suffix='.js'):
    path = tmp_path / ('sample' + suffix)
    language = 'typescript' if suffix == '.ts' else 'javascript'
    if mode == 'builder':
        path.write_text(source, encoding='utf-8')
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None and record['language'] == language
        assert path.read_text(encoding='utf-8') == source
        return [row for row in record['items'] if row['kind'] == 'function']
    if mode == 'factory':
        return [item.to_dict() for item in extractors.extract_functions(str(path), language, source)]
    return [item.to_dict() for item in extractors.JavaScriptExtractor().extract(str(path), source)]


@pytest.mark.parametrize('mode', ['direct', 'factory', 'builder'])
@pytest.mark.parametrize('suffix', ['.js', '.ts'])
@pytest.mark.parametrize('header,visibility', [
    ('function /* exported API */ run() {', None),
    ('async function /* API */ run(value) {', None),
    ('export function /* API */ run(value, other) {', 'exported'),
    ('function /* API */ *run(value) {', None),
    ('export async function /* API */ * run(value) {', 'exported'),
    ('function /* API */ run /* name */ ( /* parameter */ value) /* body */ {', None),
])
def test_original_api_name_physical_span_and_metadata(header, visibility, suffix, mode, tmp_path):
    source = '// physical header follows\n' + header + '\n return 1;\n}\n'
    rows = _rows(source, mode, tmp_path, suffix)
    assert [(row['name'], row['line_start'], row['line_end']) for row in rows] == [('run', 2, 4)]
    row = rows[0]
    assert row['signature'] is None
    assert row['metadata'].get('visibility') == visibility
    if mode == 'builder':
        assert isinstance(row['span_hash'], str) and len(row['span_hash']) == 12
        row = {key:value for key,value in row.items() if key != 'span_hash'}
    else:
        assert 'span_hash' not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict() == row
    assert source.split('\n')[1] == header


@pytest.mark.parametrize('mode', ['direct', 'factory', 'builder'])
def test_old_seen_priority_and_shared_event_span_preserved(mode, tmp_path):
    source = 'function run() {}\nfunction /* overload */ run(value) {}\nfunction /* API */ next() {\n // } ignored\n return 1;\n}\n'
    assert [(row['name'], row['line_start'], row['line_end']) for row in _rows(source, mode, tmp_path)] == [('run',1,1),('next',3,6)]
    source = 'function /* overload */ run(value) {}\nfunction run() {}\n'
    assert [(row['name'], row['line_start']) for row in _rows(source, mode, tmp_path)] == [('run',2)]


@pytest.mark.parametrize('source', [
    '// function /* API */ ghost() {}\n',
    '/* function /* API */ ghost() {} */\n',
    'const text="function /* API */ ghost() {}";\n',
    'const text=`function /* API */ ghost() {}`;\n',
    'const pattern=/function /* API */ ghost()/;\n',
    'const value = function /* API */ ghost() {};\n',
    'const value = { function /* API */ ghost() {} };\n',
    'function /* API */ ghosté() {}\n',
    'function /* API */ ghost(value = callback()) {}\n',
    'function /* API */ ghost({value}) {}\n',
    'function /* API */ ghost(value, value) {}\n',
    'function /* API */ ghost(value: string) {}\n',
    'function /* API */ ghost<T>(value) {}\n',
    'function /* API */ ghost(value);\n',
    'function /* API unclosed ghost() {}\n',
])
def test_new_route_does_not_invent_declaration_from_unknown_or_noncode(source, tmp_path):
    # Compare against the exact original patterns for legacy observations;
    # the fixture uses comment separation so no original named row is expected.
    assert not any(row['name'] == 'ghost' for row in _rows(source, 'factory', tmp_path))


@pytest.mark.parametrize('uncertain', [
    'const text="literal";', 'const text=`template`;',
    'const regex=/pattern/;', 'const division=left / right;',
    'const node=<node/>;', '// raw \\u0061', '#unknown',
    'const nonASCII=é;', '/* unclosed',
])
def test_uncertain_whole_source_preserves_ordinary_legacy_only(uncertain, tmp_path):
    source = 'function ordinary() {}\n' + uncertain + '\nfunction /* API */ ghost() {}\n'
    names = [row['name'] for row in _rows(source, 'factory', tmp_path)]
    assert 'ordinary' in names and 'ghost' not in names


def test_comment_body_fake_header_caps_and_crlf(tmp_path):
    source = '/*\nfunction /* API */ ghost() {}\n*/\nfunction ordinary() {}\n'
    # Legacy code-line rules remain authoritative; optional route adds no ghost.
    assert 'ghost' not in [row['name'] for row in _rows(source, 'factory', tmp_path)]
    source = 'function /* API */ run() {\r\n return 1;\r\n}\r\n'
    assert [(row['name'],row['line_start'],row['line_end']) for row in _rows(source,'factory',tmp_path)] == [('run',1,3)]
    source = 'function /* API */ run() {}\n'
    assert _rows('//'+'x'*65536+'\n'+source,'factory',tmp_path) == []
    assert _rows('function /*'+'x'*16384+'*/ run() {}\n','factory',tmp_path) == []
