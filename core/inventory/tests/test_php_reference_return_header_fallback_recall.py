"""Closed named PHP reference-return declarations are raw fallback units."""
from pathlib import Path
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _original_fallback(monkeypatch):
    root=Path(__file__).resolve().parents[3]
    assert Path(extractors.__file__).resolve()==root/'core/inventory/extractors.py'
    monkeypatch.setattr(extractors,'_TS_AVAILABLE',False)


def _rows(source,mode,tmp_path,suffix='.php'):
    path=tmp_path/('sample'+suffix)
    if mode=='builder':
        path.write_text(source,encoding='utf-8')
        record=_process_single_file(path,tmp_path,[],skip_generated=False)
        assert record is not None and record['language']=='php'
        assert path.read_bytes()==source.encode('utf-8')
        return [row for row in record['items'] if row['kind']=='function']
    if mode=='factory':
        return [row.to_dict() for row in extractors.extract_functions(str(path),'php',source)]
    return [row.to_dict() for row in extractors.GenericExtractor().extract(str(path),source)]


@pytest.mark.parametrize('mode',['direct','factory','builder'])
@pytest.mark.parametrize('header',[
    'function &run() {','function & run($value) {',
    'function &run($value, $other) {','function /* declaration */ &run() {',
])
def test_original_api_reference_return_raw_name_header_and_unknown_metadata(header,mode,tmp_path):
    source='<?php\n// physical header follows\n'+header+'\n static $result=1;\n return $result;\n}\n'
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==[('run',3)]
    row=rows[0]
    assert row['line_end'] is None and row['signature'] is None
    assert row.get('metadata') is None and 'span_hash' not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict()==row
    assert source.split('\n')[2]==header


@pytest.mark.parametrize('mode',['direct','factory','builder'])
def test_old_seen_priority_ordinary_functions_and_comment_context(mode,tmp_path):
    source='<?php\nfunction run() {}\nfunction &run($value) {}\nfunction &after() {static $value=1;return $value;}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('run',2),('after',4)]
    source='<?php\nfunction &run() {static $value=1;return $value;}\nfunction run() {}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('run',3)]
    source='<?php\n/*\nfunction &ghost() {}\n*/\n// function &ghost() {}\nfunction &real() {static $value=1;return $value;}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('real',6)]


@pytest.mark.parametrize('source',[
    'function &ghost() {}\n',
    'plain text\n<?php\nfunction &ghost() {}\n',
    '<?phpx\nfunction &ghost() {}\n',
    '<?php\n?>\nfunction &ghost() {}\n',
    '<?php\n$text="function &ghost() {}";\n',
    '<?php\n$text=<<<TEXT\nfunction &ghost() {}\nTEXT;\n',
    '<?php\n$callback=function &($value) {};\n',
    '<?php\n$callback=function &ghost() {};\n',
    '<?php\nfunction &ghost(int $value) {}\n',
    '<?php\nfunction &ghost(&$value) {}\n',
    '<?php\nfunction &ghost($value=1) {}\n',
    '<?php\nfunction &ghost(...$values) {}\n',
    '<?php\nfunction &ghost(): int {}\n',
    '<?php\nfunction &ghost();\n',
    '<?php\nfunction &ghosté() {}\n',
    '<?php\nclass C {\n function &ghost() {}\n}\n',
    '<?php\nfunction outer() {\n function &ghost() {}\n}\n',
    '<?php\n/* unfinished\nfunction &ghost() {}\n',
])
def test_noncode_partial_context_and_unproved_parameter_or_owner_refuse_optional_route(source,tmp_path):
    assert 'ghost' not in [row['name'] for row in _rows(source,'factory',tmp_path)]


@pytest.mark.parametrize('unknown',['# unknown layout','// raw \\u0061','// é',
    '$text=`command`;','$text=\'literal\';','$value=left / right;'])
def test_unknown_source_preserves_existing_ordinary_rows(unknown,tmp_path):
    source='<?php\nfunction ordinary() {}\n'+unknown+'\nfunction &ghost() {}\n'
    names=[row['name'] for row in _rows(source,'factory',tmp_path)]
    assert 'ordinary' in names and 'ghost' not in names


def test_source_header_caps_uppercase_suffix_crlf_and_tag_row(tmp_path):
    source='<?php\r\nfunction &run() {static $value=1;return $value;}\r\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,'direct',tmp_path,'.PHP')]==[('run',2)]
    source='<?php function &run() {static $value=1;return $value;}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,'factory',tmp_path)]==[('run',1)]
    source='<?php\nfunction &run() {}\n'
    for suffix in ('.inc','.cs','.kt','.rs'):
        assert extractors.GenericExtractor().extract('sample'+suffix,source)==[]
    assert _rows('<?php\n//'+'x'*65536+'\nfunction &run() {}\n','factory',tmp_path)==[]
    assert _rows('<?php\nfunction &'+' '*4097+'run() {}\n','factory',tmp_path)==[]


@pytest.mark.parametrize('mode',['direct','factory','builder'])
@pytest.mark.parametrize('halt',[
    '__halt_compiler();','__HaLt_CoMpIlEr();',
    '__halt_compiler /* boundary trivia */ ( /* no args */ ) ;',
    '__halt_compiler\n(/* boundary trivia */)\n;',
])
def test_compiler_halt_data_cannot_supply_new_reference_function(halt,mode,tmp_path):
    source='<?php\nfunction ordinary() {}\n'+halt+'\nfunction &ghost() {}\n'
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==[('ordinary',2)]
    assert all(row['line_end'] is None and row['signature'] is None and 'span_hash' not in row for row in rows)


@pytest.mark.parametrize('mode',['direct','factory','builder'])
def test_halt_reference_refuses_whole_new_route_but_comments_and_longer_tokens_do_not(mode,tmp_path):
    source='<?php\nfunction &before() {static $value=1;return $value;}\n__halt_compiler();\nfunction &ghost() {}\n'
    assert _rows(source,mode,tmp_path)==[]
    source='<?php\n// __halt_compiler(); comment only\n/* __HALT_COMPILER(); */\nfunction &run() {static $value=1;return $value;}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('run',4)]
    source='<?php\nfunction &my__halt_compiler_name() {static $value=1;return $value;}\n'
    assert [(row['name'],row['line_start']) for row in _rows(source,mode,tmp_path)]==[('my__halt_compiler_name',2)]


@pytest.mark.parametrize('parameters', ['', ' ', '\t', ' \t \t', '$value',
    ' $value \t', '$value, \t$other \t', ', ', '$value, ', '$value $other'])
@pytest.mark.parametrize('tail', [') {', ') ;', '!'])
def test_reference_header_whitespace_preserves_original_match_spans(parameters, tail):
    import re

    original = re.compile('^[ \\t]*function[ \\t]+&[ \\t]*([A-Za-z_][A-Za-z0-9_]{0,127})[ \\t]*\\([ \\t]*(?:\\$[A-Za-z_][A-Za-z0-9_]{0,127}(?:[ \\t]*,[ \\t]*\\$[A-Za-z_][A-Za-z0-9_]{0,127}){0,7})?[ \\t]*\\)[ \\t]*\\{')
    source = ' \tfunction &run(' + parameters + tail
    before = original.match(source)
    after = extractors.GenericExtractor._PHP_REF_HEAD.match(source)
    assert (after is None) is (before is None)
    if before is not None:
        assert after.span() == before.span()
        assert after.groups() == before.groups()


@pytest.mark.parametrize('mode', ['direct', 'factory', 'builder'])
@pytest.mark.parametrize('parameters', [' \t \t', ' $value \t', '$value, \t$other \t'])
def test_reference_header_horizontal_layout_preserves_physical_name(parameters, mode, tmp_path):
    source = '<?php\nfunction &run(' + parameters + ') {\n return $value;\n}\n'
    rows = _rows(source, mode, tmp_path)
    assert [(row['name'], row['line_start']) for row in rows] == [('run', 2)]
    assert rows[0]['line_end'] is None and rows[0]['signature'] is None
