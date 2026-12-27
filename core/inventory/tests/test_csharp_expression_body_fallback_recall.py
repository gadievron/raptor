"""Original fallback primitive C# expression-body header observations."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch, suffix='.cs'):
    # Select the genuine pre-existing fallback lane, not a fake parser or
    # claim about installed C# grammar resources/native source execution.
    monkeypatch.setattr(extractors, '_TS_AVAILABLE', False)
    path = tmp_path / ('sample' + suffix)
    if mode == 'builder':
        path.write_text(source, encoding='utf-8')
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None and record['language'] == 'csharp'
        return [row for row in record['items'] if row['kind'] == 'function']
    if mode == 'factory':
        return [row.to_dict() for row in extractors.extract_functions(str(path), 'csharp', source)]
    return [row.to_dict() for row in extractors.GenericExtractor().extract(str(path), source)]



@pytest.mark.parametrize('mode', ['generic', 'factory', 'builder'])
@pytest.mark.parametrize('header', [
    '    static int Next(int x) => x + 1;',
    '    public int Next(int x, int y) => x * y;',
    '    private bool Next() => true;',
    '    internal object Next() => null;',
])
def test_original_expression_body_header(header, mode, tmp_path, monkeypatch):
    source = 'class C {\n'+header+'\n}\n'
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('Next', 2)]
    row = rows[0]
    assert row['line_end'] is None and row['signature'] is None
    assert row.get('metadata') is None and 'span_hash' not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict() == row
    assert source.split('\n')[1] == header


@pytest.mark.parametrize('mode', ['generic', 'factory', 'builder'])
def test_ordinary_tuple_escaped_and_source_order_stay(mode, tmp_path, monkeypatch):
    source = ('class C {\npublic int Before() { return 1; }\n'
              'static int Next(int x) => x + 1;\n'
              'public (int,int) Pair() { return (1,2); }\n'
              'public void @class() {}\npublic void After() {}\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [
        ('Before',2), ('Next',3), ('Pair',4), ('@class',5), ('After',6)]


@pytest.mark.parametrize('fragment', [
    '// static int Ghost(int x) => x + 1;',
    '/*\nstatic int Ghost(int x) => x + 1;\n*/',
    'string note = "static int Ghost(int x) => x + 1;";',
    'int value = 1;', 'int Ghost = x => x + 1;',
    'public C(int x) => x;',
    'static int Ghost(int x);', 'static int Ghost(int x) =>;',
    'static int Ghost(int x) => x + 1',
    'static int Ghosté(int x) => x;',
    'static int Ghost<T>(int x) => x;',
    'static int Ghost(Custom x) => 1;',
    'static int Ghost(int x) => Call(x);',
    'static (int,int) Ghost(int x) => (x,x);',
])
def test_no_phantom_or_unproved_new_header(fragment, tmp_path, monkeypatch):
    rows = _rows('class C {\n'+fragment+'\n}\n', 'builder', tmp_path, monkeypatch)
    assert not any(row['name'] in {'Ghost', 'Ghosté', 'C'} for row in rows)


@pytest.mark.parametrize('marker', ['string s=@"x";', 'string s=$"x";',
    'string s="""x""";', '// raw \\u0061', '#if OPTION\n#endif', '/* unclosed'])
def test_unknown_source_declines_only_new_route(marker, tmp_path, monkeypatch):
    source = 'class C {\npublic void Ordinary() {}\n'+marker+'\nstatic int Next(int x) => x+1;\n}\n'
    names = [row['name'] for row in _rows(source, 'factory', tmp_path, monkeypatch)]
    assert 'Ordinary' in names and 'Next' not in names


def test_caps_non_csharp_and_duplicate_priority(tmp_path, monkeypatch):
    source = 'class C {\nstatic int Next(int x) => x+1;\n}\n'
    for suffix in ('.inc', '.java', '.c', '.unknown'):
        assert _rows(source, 'generic', tmp_path, monkeypatch, suffix) == []
    capped = '/*'+'x'*65536+'*/\n'+source
    assert _rows(capped, 'generic', tmp_path, monkeypatch) == []
    duplicate = 'class C {\npublic int Next() { return 1; }\nstatic int Next(int x) => x+1;\n}\n'
    rows = _rows(duplicate, 'factory', tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('Next',2)]


@pytest.mark.parametrize('mode', ['generic', 'factory', 'builder'])
@pytest.mark.parametrize('expression_first', [False, True])
def test_tuple_overload_retains_existing_seen_priority(mode, expression_first, tmp_path, monkeypatch):
    tuple_header = '(int,int) Next() { return (1,2); }'
    expression_header = 'static int Next(int x) => x + 1;'
    headers = [expression_header, tuple_header] if expression_first else [tuple_header, expression_header]
    source = 'class C {\n'+'\n'.join(headers)+'\n}\n'
    rows = _rows(source, mode, tmp_path, monkeypatch)
    expected_line = 3 if expression_first else 2
    assert [(row['name'], row['line_start']) for row in rows] == [('Next', expected_line)]
    assert source.split('\n')[expected_line-1] == tuple_header
    assert rows[0]['signature'] is None and rows[0]['line_end'] is None


@pytest.mark.parametrize('mode', ['generic', 'factory', 'builder'])
@pytest.mark.parametrize('expression_first', [False, True])
def test_escaped_raw_name_remains_distinct_from_bare_overload(mode, expression_first, tmp_path, monkeypatch):
    escaped = 'public int @Next() { return 1; }'
    expression = 'static int Next(int x) => x + 1;'
    headers = [expression, escaped] if expression_first else [escaped, expression]
    source = 'class C {\n'+'\n'.join(headers)+'\n}\n'
    rows = _rows(source, mode, tmp_path, monkeypatch)
    expected = [('Next',2), ('@Next',3)] if expression_first else [('@Next',2), ('Next',3)]
    assert [(row['name'], row['line_start']) for row in rows] == expected
    assert all(row['line_end'] is None and row['signature'] is None for row in rows)
