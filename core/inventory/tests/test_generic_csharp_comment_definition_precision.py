"""Proved plain C# comments cannot claim Generic fallback method identity."""
from pathlib import Path
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _original_fallback(monkeypatch):
    root=Path(__file__).resolve().parents[3]
    assert Path(extractors.__file__).resolve()==root/'core/inventory/extractors.py'
    monkeypatch.setattr(extractors,'_TS_AVAILABLE',False)


def _rows(source,mode,tmp_path,suffix='.cs'):
    path=tmp_path/('sample'+suffix)
    if mode=='builder':
        path.write_text(source,encoding='utf-8')
        record=_process_single_file(path,tmp_path,[],skip_generated=False)
        assert record is not None and record['language']=='csharp'
        assert path.read_bytes()==source.encode('utf-8')
        return [row for row in record['items'] if row['kind']=='function']
    if mode=='factory':
        return [row.to_dict() for row in extractors.extract_functions(str(path),'csharp',source)]
    return [row.to_dict() for row in extractors.GenericExtractor().extract(str(path),source)]


@pytest.mark.parametrize('mode',['direct','factory','builder'])
@pytest.mark.parametrize('comment',[
    '// void Ghost() {}\n',
    '/*\nvoid Ghost() { }\n*/\n',
    '/* void Ghost() {} */\n',
])
def test_proved_comment_is_not_method_and_does_not_take_seen_name(comment,mode,tmp_path):
    source=comment+'void Ghost() { }\nvoid Real() {}\n'
    start=comment.count('\n')+1
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==[('Ghost',start),('Real',start+1)]
    for row in rows:
        assert row['line_end'] is None and row['signature'] is None
        assert row.get('metadata') is None and 'span_hash' not in row
        assert extractors.FunctionInfo.from_dict(row).to_dict()==row
    assert source.split('\n')[rows[0]['line_start']-1]=='void Ghost() { }'


@pytest.mark.parametrize('mode',['direct','factory','builder'])
def test_comments_only_newlines_crlf_allman_and_real_rows(mode,tmp_path):
    assert _rows('/*\nvoid Ghost() {}\n*/\n',mode,tmp_path)==[]
    source='void Before() {}\r\n/* void Ghost() {} */ void Real() {}\r\nvoid Allman()\r\n/* trivia */\r\n{\r\n}\r\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('Before',1),('Real',2),('Allman',3)]
    source='void /* trivia */ Real() {}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('Real',1)]


@pytest.mark.parametrize('unknown',[
    'string value="literal";', 'char value=\'x\';', 'string value=@"verbatim";',
    'string value=$"{interpolation}";', 'string value="""raw""";',
    'void @Escaped() {}', '// raw \\u0061', '#if UNKNOWN', 'int é;',
    'int value=left / right;', '/* unclosed',
])
def test_unknown_source_preserves_entire_legacy_named_rows(unknown,tmp_path):
    source=unknown+'\n// void Ghost() {}\nvoid Real() {}\n'
    names=[row['name'] for row in _rows(source,'factory',tmp_path)]
    assert 'Ghost' in names and 'Real' in names


@pytest.mark.parametrize('mode',['direct','factory','builder'])
def test_existing_shape_priority_and_unknown_spans_remain(mode,tmp_path):
    for source,expected in [
        ('(int,int) Next() {}\nint Next(int value)=>value;\n',[('Next',1)]),
        ('int Next(int value)=>value;\n(int,int) Next() {}\n',[('Next',2)]),
        ('int @Next() {}\nint Next()=>1;\n',[('@Next',1),('Next',2)]),
        ('void First() {}\nvoid First(int value) {}\n',[('First',1)]),
    ]:
        rows=_rows(source,mode,tmp_path)
        assert [(row['name'],row['line_start']) for row in rows]==expected
        assert all(row['line_end'] is None and row['signature'] is None and 'span_hash' not in row for row in rows)


def test_other_languages_uppercase_suffix_and_bounds(tmp_path):
    source='// void Ghost() {}\nvoid Real() {}\n'
    for suffix in ('.inc','.kt','.rs','.scala','.php','.java'):
        assert [row.name for row in extractors.GenericExtractor().extract('sample'+suffix,source)]==['Ghost','Real']
    assert [row['name'] for row in _rows(source,'direct',tmp_path,'.CS')]==['Real']
    huge='//'+'x'*65536+'\n'+source
    assert 'Ghost' in [row['name'] for row in _rows(huge,'factory',tmp_path)]
    huge='//'+'x'*16385+'\n'+source
    assert 'Ghost' in [row['name'] for row in _rows(huge,'factory',tmp_path)]


@pytest.mark.parametrize('mode',['direct','factory','builder'])
@pytest.mark.parametrize('source,expected',[
    ('/* unclosed\n// void Ghost() {}\nvoid Real() {}\n',[('Ghost',2),('Real',3)]),
    ('void Before() {}\n/* unclosed\nvoid Ghost() {}\n',[('Before',1),('Ghost',3)]),
    ('void Real() {}\n// /* void Ghost() {}',[('Real',1)]),
    ('// /* not a block opener\nvoid Real() {}\n',[('Real',2)]),
    ('/* complete */\nvoid Real() {}\n// EOF comment',[('Real',2)]),
])
def test_explicit_block_closure_and_line_comment_eof_preserve_unknown_legacy(source,expected,mode,tmp_path):
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==expected
    assert all(row['line_end'] is None and row['signature'] is None and 'span_hash' not in row for row in rows)
