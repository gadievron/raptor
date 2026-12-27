"""Bare constructor fallback requires exact closed class/member source proof."""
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
@pytest.mark.parametrize('head',['Widget() {','Widget(int value) {','Widget(int value, bool active) {'])
def test_original_api_constructor_header_rawname_and_unknown_metadata(head,mode,tmp_path):
    source='class Widget {\n '+head+'\n int local=1;\n }\n}\n'
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==[('Widget',2)]
    row=rows[0]
    assert row['line_end'] is None and row['signature'] is None
    assert row.get('metadata') is None and 'span_hash' not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict()==row
    assert source.split('\n')[1]==' '+head


@pytest.mark.parametrize('mode',['direct','factory','builder'])
def test_body_call_new_initializer_and_wrong_owner_do_not_become_constructors(mode,tmp_path):
    source='class Widget {\n Widget() {}\n void Real() {\n Widget();\n var value = new Widget() { };\n }\n Other() {}\n}\n'
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==[('Widget',2),('Real',3)]
    source='class Widget {\n void Real() {\n Widget();\n var value = new Widget() { };\n }\n}\n'
    assert [row['name'] for row in _rows(source,mode,tmp_path)]==['Real']


@pytest.mark.parametrize('source',[
    'Widget() {}\n',
    'class Other {\n Widget() {}\n}\n',
    'class Widget<T> {\n Widget() {}\n}\n',
    'class Widget : Base {\n Widget() {}\n}\n',
    'class Widget() {\n Widget() {}\n}\n',
    'class Widget {\n Widget() {}\n',
    'class Widget {\n Widget() {}\n}\nclass Other {}\n',
    'class Outer {\n class Widget {\n Widget() {}\n }\n}\n',
    'namespace N {\nclass Widget {\n Widget() {}\n}\n}\n',
    'struct Widget {\n Widget() {}\n}\n',
    'class Widget {\n Widget(no_type) {}\n}\n',
    'class Widget {\n Widget(int value=1) {}\n}\n',
    'class Widget {\n Widget() : base() {}\n}\n',
])
def test_unproved_owner_or_constructor_syntax_declines_only_optional_rows(source,tmp_path):
    if source == 'class Widget() {\n Widget() {}\n}\n':
        # The pre-existing generic pattern observes this primary class header.
        # The new closed constructor route must not add its unsupported row2.
        rows = _rows(source,'factory',tmp_path)
        assert [(row['name'],row['line_start']) for row in rows] == [('Widget',1)]
        assert all(row['line_start'] != 2 for row in rows)
        assert rows[0]['line_end'] is None and rows[0]['signature'] is None
    else:
        assert 'Widget' not in [row['name'] for row in _rows(source,'factory',tmp_path)]


@pytest.mark.parametrize('mode',['direct','factory','builder'])
def test_existing_seen_priority_and_noncode_context(mode,tmp_path):
    for source,start in [
        ('class Widget {\n Widget() {}\n public Widget(int value) {}\n}\n',3),
        ('class Widget {\n public Widget(int value) {}\n Widget() {}\n}\n',2),
    ]:
        assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('Widget',start)]
    source='class Widget {\n /* Widget() {} */\n // Widget() {}\n void Real() {}\n}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('Real',4)]


@pytest.mark.parametrize('unknown',['string text="literal";','char ch=\'x\';','int é;',
    '#if UNKNOWN','// raw \\u0061','/* unfinished'])
def test_uncertain_complete_source_does_not_authorize_bare_constructor(unknown,tmp_path):
    source='class Widget {\n Widget() {}\n '+unknown+'\n}\n'
    assert 'Widget' not in [row['name'] for row in _rows(source,'factory',tmp_path)]


def test_suffix_crlf_sourcecaps_and_old_shape_neighbors(tmp_path):
    source='class Widget {\r\n Widget() {}\r\n}\r\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,'direct',tmp_path,'.CS')]==[('Widget',2)]
    for suffix in ('.inc','.java','.kt','.rs'):
        assert extractors.GenericExtractor().extract('sample'+suffix,source)==[]
    source='//'+'x'*65536+'\nclass Widget {\n Widget() {}\n}\n'
    assert _rows(source,'factory',tmp_path)==[]
    source='class Widget {\n (int,int) Pair() {}\n int Next()=>1;\n}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,'factory',tmp_path)]==[('Pair',2),('Next',3)]


@pytest.mark.parametrize('mode',['direct','factory','builder'])
@pytest.mark.parametrize('source,expected',[
    ('class Widget {\n Widget value = new\n Widget() { };\n}\n',[]),
    ('class Widget {\n Widget value = new Widget() { };\n}\n',[]),
    ('class Widget {\n Widget value = new /* continuation */\n /* same field */ Widget() { };\n}\n',[]),
    ('class Widget {\n Widget value = new\n Widget() { };\n Widget() {}\n}\n',[('Widget',4)]),
    ('class Widget {\n int value;\n Widget() {}\n}\n',[('Widget',3)]),
    ('class Widget {\n int value = 1;\n /* fresh member */\n Widget() {}\n}\n',[('Widget',4)]),
    ('class Widget {\n void Real() { int value=1; }\n Widget() {}\n}\n',[('Real',2),('Widget',3)]),
    ('class Widget {\n void Real()\n { int value=1; }\n Widget() {}\n}\n',[('Real',2),('Widget',4)]),
])
def test_fresh_member_boundary_not_split_new_initializer(source,expected,mode,tmp_path):
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==expected
    assert all(row['line_end'] is None and row['signature'] is None and 'span_hash' not in row for row in rows)
