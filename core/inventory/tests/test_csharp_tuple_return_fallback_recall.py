"""Closed C# tuple return declarations in the original span-less fallback."""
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
    '    static (int, int) Pair(int x) { return (x,x); }',
    '    public (int Left, int Right) Pair(int x) { return (x,x); }',
    '    private static (string Text, bool Ok, long Count) Pair() { return ("x",true,1); }',
    '    internal (byte, short, uint, ulong) Pair() { return (1,2,3,4); }',
])
def test_original_generic_factory_and_builder_keep_tuple_method_raw_header(header, mode, tmp_path, monkeypatch):
    source = 'class C {\n' + header + '\n}\n'
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('Pair', 2)]
    row = rows[0]
    assert row['line_end'] is None
    assert row['signature'] is None
    assert row.get('metadata') is None
    assert 'span_hash' not in row
    assert source.split('\n')[row['line_start']-1] == header


@pytest.mark.parametrize('mode', ['generic', 'factory', 'builder'])
def test_allman_comments_and_attribute_sibling_preserve_physical_tuple_header(mode, tmp_path, monkeypatch):
    source = ('class C {\n[Obsolete]\n'
              'public (int Left, /* type trivia */ int Right) Pair(int x) // header\n'
              '/* brace trivia */\n{\nreturn (x,x);\n}\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('Pair', 3)]
    assert rows[0]['line_end'] is None


@pytest.mark.parametrize('mode', ['generic', 'factory', 'builder'])
def test_scalar_escaped_generic_neighbor_and_local_function_contract(mode, tmp_path, monkeypatch):
    source = ('class C {\npublic int Before() { return 1; }\n'
              'public (int,int) Pair(int x) { return (x,x); }\n'
              'public void @class() {}\npublic void After() {}\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [
        ('Before',2), ('Pair',3), ('@class',4), ('After',5)]
    # Local named functions are function observations, not guessed members.
    source = ('class C {\npublic void Outer() {\n'
              '(int,int) Local(int x) { return (x,x); }\n}\n}\n')
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start']) for row in rows] == [('Outer',2), ('Local',3)]
    assert all(row.get('metadata') is None for row in rows)
    # Existing unsupported generic-return/function forms remain unchanged.
    generic = 'class C {\nSystem.Collections.Generic.List<int> Generic(int x) { return null; }\n}\n'
    expected = [row.to_dict() for row in extractors.GenericExtractor().extract('sample.inc', generic)]
    assert _rows(generic, mode, tmp_path, monkeypatch) == expected


@pytest.mark.parametrize('fragment', [
    '(int,int) pair = (1,2);',
    '(int a,int b) = Pair(1);',
    'var pair = ((int,int)) value;',
    'Pair(1);',
    '(int,int) Declared(int x);',
    '(int,int) Expression(int x) => (x,x);',
    '(int Same,int Same) Duplicate() { return (1,2); }',
    '(int,int) Partialé() { return (1,2); }',
    '(Custom,Custom) Unproved() { return (null,null); }',
    '((int,int),int) Nested() { return ((1,2),3); }',
    '// (int,int) Ghost() {}',
    '/*\n(int,int) Ghost() {}\n*/',
    'string note = "(int,int) Ghost() {}";',
])
def test_closed_method_shape_does_not_invent_tuple_variable_cast_call_or_noncode(fragment, tmp_path, monkeypatch):
    rows = _rows('class C {\n' + fragment + '\n}\n', 'builder', tmp_path, monkeypatch)
    assert not any(row['name'] in {'Pair','Declared','Expression','Duplicate','Partial','Unproved','Nested','Ghost'}
                   for row in rows)


@pytest.mark.parametrize('marker', [
    'string note=@"unverified";', 'string note=$"unverified";',
    'string note="""unverified""";', '// raw \\u0061',
    '#if OPTION\n#endif',
])
def test_new_route_declines_ambiguous_source_without_removing_scalar_rows(marker, tmp_path, monkeypatch):
    source = ('class C {\npublic void Ordinary() {}\n' + marker
              + '\npublic (int,int) Pair() { return (1,2); }\n}\n')
    rows = _rows(source, 'factory', tmp_path, monkeypatch)
    names = [row['name'] for row in rows]
    assert 'Ordinary' in names and 'Pair' not in names


def test_source_and_line_caps_and_brace_lookahead_are_closed(tmp_path, monkeypatch):
    source = '/*'+'x'*65536+'*/\npublic void Ordinary() {}\n(int,int) Pair() { return (1,2); }\n'
    names = [row['name'] for row in _rows(source, 'factory', tmp_path, monkeypatch)]
    assert 'Ordinary' in names and 'Pair' not in names
    source = 'public void Ordinary() {}\n'+' '*16385+'(int,int) Pair() { return (1,2); }\n'
    assert [row['name'] for row in _rows(source, 'factory', tmp_path, monkeypatch)] == ['Ordinary']
    source = '(int,int) Pair()\n\n\n\n{\nreturn (1,2);\n}\n'
    assert _rows(source, 'generic', tmp_path, monkeypatch) == []


@pytest.mark.parametrize('suffix', ['.c', '.inc', '.java', '.unknown'])
def test_new_tuple_domain_is_csharp_path_only(suffix):
    source = '(int,int) Pair(int x) { return (x,x); }\n'
    assert extractors.GenericExtractor().extract('sample'+suffix, source) == []
