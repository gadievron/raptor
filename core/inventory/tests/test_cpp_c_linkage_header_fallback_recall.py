"""Closed primitive extern-C linkage declarations in original C++ fallback."""
from pathlib import Path
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _original_fallback(monkeypatch):
    root=Path(__file__).resolve().parents[3]
    assert Path(extractors.__file__).resolve()==root/'core/inventory/extractors.py'
    monkeypatch.setattr(extractors,'_TS_AVAILABLE',False)


def _rows(source,mode,tmp_path,suffix='.cpp'):
    path=tmp_path/('sample'+suffix)
    if mode=='builder':
        path.write_text(source,encoding='utf-8')
        record=_process_single_file(path,tmp_path,[],skip_generated=False)
        assert record is not None and record['language']=='cpp'
        assert path.read_bytes()==source.encode('utf-8')
        return [row for row in record['items'] if row['kind']=='function']
    if mode=='factory':
        return [row.to_dict() for row in extractors.extract_functions(str(path),'cpp',source)]
    return [row.to_dict() for row in extractors.CExtractor().extract(str(path),source)]


@pytest.mark.parametrize('mode',['direct','factory','builder'])
@pytest.mark.parametrize('suffix',['.cpp','.cc','.C'])
@pytest.mark.parametrize('parameters',['','void','int value','int value, bool active'])
def test_original_api_linkage_function_name_source_span_and_metadata(parameters,suffix,mode,tmp_path):
    source='// literal physical header follows\nextern "C" int run('+parameters+') {\n return 1;\n}\n'
    rows=_rows(source,mode,tmp_path,suffix)
    assert [(row['name'],row['line_start'],row['line_end']) for row in rows]==[('run',2,4)]
    row=rows[0]
    assert row['signature'] is None
    assert row['metadata']['visibility']=='extern' and row['metadata']['return_type']=='int'
    if mode=='builder':
        assert isinstance(row['span_hash'],str) and len(row['span_hash'])==12
        row={key:value for key,value in row.items() if key!='span_hash'}
    else:
        assert 'span_hash' not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict()==row
    assert source.split('\n')[row['line_start']-1].startswith('extern "C" int run(')


@pytest.mark.parametrize('mode',['direct','factory','builder'])
def test_original_seen_priority_regular_functions_and_existing_end_pass(mode,tmp_path):
    source='int run() {}\nextern "C" int run(int value) {}\nextern "C" void after() {\n /* ignored } */\n return;\n}\n'
    assert [(row['name'],row['line_start'],row['line_end']) for row in _rows(source,mode,tmp_path)]==[('run',1,1),('after',3,6)]
    source='extern "C" int run(int value) {}\nint run() {}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('run',2)]


@pytest.mark.parametrize('source',[
    '/*\nextern "C" int ghost() {}\n*/\n',
    '// extern "C" int ghost() {}\n',
    'const char *text="extern \\"C\\" int ghost() {}";\n',
    'const char *text=R"TAG(\nextern "C" int ghost() {}\n)TAG";\n',
    'extern "C" int ghost;\n',
    'extern "C" int ghost();\n',
    'extern "C++" int ghost() {}\n',
    'extern "C" int ghost() noexcept {}\n',
    'extern "C" int ghost(int (*callback)()) {}\n',
    'extern "C" int *ghost() {}\n',
    'extern "C" int ghost(int value=1) {}\n',
    'extern "C" int ghosté() {}\n',
    '#define OMIT(...)\nOMIT(\nextern "C" int ghost() {}\n)\n',
    'OMIT(\nextern "C" int ghost() {}\n)\n',
    'class C {\nextern "C" int ghost() {}\n};\n',
])
def test_no_new_linkage_function_from_noncode_variable_prototype_or_unsupported_header(source,tmp_path):
    assert 'ghost' not in [row['name'] for row in _rows(source,'factory',tmp_path)]


@pytest.mark.parametrize('unknown',[
    '#include "unknown.h"','const char *text="literal";', 'char ch=\'x\';',
    '// raw \\u0061\nint é;', 'int value=left / right;', '/* unclosed',
    '%:define UNKNOWN', '??=define UNKNOWN',
])
def test_unknown_source_preserves_ordinary_legacy_only(unknown,tmp_path):
    source='int ordinary() {}\n'+unknown+'\nextern "C" int ghost() {}\n'
    rows=_rows(source,'factory',tmp_path)
    assert 'ordinary' in [row['name'] for row in rows] and 'ghost' not in [row['name'] for row in rows]


def test_linkage_block_legacy_control_suffix_crlf_and_caps(tmp_path):
    source='extern "C" {\nint ordinary() {}\n}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,'factory',tmp_path)]==[('ordinary',2)]
    source='extern "C" int run() {\r\n return 1;\r\n}\r\n'
    assert [(row['name'],row['line_start'],row['line_end']) for row in _rows(source,'factory',tmp_path)]==[('run',1,3)]
    assert extractors.CExtractor().extract('sample.c',source)==[]
    assert _rows('//'+'x'*65536+'\n'+source,'factory',tmp_path)==[]
    assert _rows('extern "C" int run('+' '*4097+') {}\n','factory',tmp_path)==[]
