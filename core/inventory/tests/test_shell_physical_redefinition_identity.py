"""Distinct physical shell declarations retain repeated literal names."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _original_source():
    root=Path(__file__).resolve().parents[3]
    actual=Path(extractors.__file__).resolve()
    assert actual==root/'core/inventory/extractors.py'
    pins=tuple(os.environ.get(key) for key in ('ANALYSIS_SHELL_MULTIPLICITY_ROOT','ANALYSIS_SHELL_MULTIPLICITY_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial shell multiplicity diagnostics'
        assert Path(pins[0]).resolve()==root
        assert hashlib.sha256(actual.read_bytes()).hexdigest()==pins[1]


def _source(first,second):
    return (first+"\n printf '%s' first\n}\nrun\n"
            +second+"\n printf '%s' second\n}\nrun\n")


@pytest.mark.parametrize('first,second',[
    ('run() {','run() {'),
    ('function run {','function run() {'),
    ('function run() {','run() {'),
    ('ns::run() {','function ns::run {'),
])
def test_original_direct_and_factory_keep_physical_redefinitions(first,second):
    source=_source(first,second)
    name='ns::run' if first.startswith('ns::') else 'run'
    for items in (extractors.ShellExtractor().extract('sample.sh',source),
                  extractors.extract_functions('sample.sh','shell',source)):
        assert [(x.name,x.line_start,x.line_end,x.signature) for x in items]==[
            (name,1,3,name+'()'),(name,5,7,name+'()')]
        assert all(x.metadata is None for x in items)


def test_original_file_record_retains_each_function_span_and_hash(tmp_path):
    source=_source('run() {','run() {')
    path=tmp_path/'sample.sh'
    path.write_bytes(source.encode('utf-8'))
    record=_process_single_file(path,tmp_path,[],skip_generated=False)
    assert record is not None and record['language']=='shell'
    assert record['sha256']==hashlib.sha256(source.encode('utf-8')).hexdigest()
    functions=[x for x in record['items'] if x.get('kind')=='function']
    assert [(x['name'],x['line_start'],x['line_end']) for x in functions]==[
        ('run',1,3),('run',5,7)]
    assert all(type(x['span_hash']) is str and x['span_hash'] for x in functions)
    assert functions[0]['span_hash']!=functions[1]['span_hash']
    # The safety net covers ordinary calls; no claim that oldbody was invisible.
    assert any(x['kind']=='interstitial' and x['line_start']<=4<=x['line_end'] for x in record['items'])
    assert path.read_bytes()==source.encode('utf-8')


def test_same_body_still_has_two_physical_declarations():
    source='run() {\n :\n}\nrun() {\n :\n}\n'
    items=extractors.ShellExtractor().extract('same.sh',source)
    assert [(x.name,x.line_start,x.line_end) for x in items]==[('run',1,3),('run',4,6)]


def test_single_header_not_doubled_and_existing_token_negatives_preserved():
    source='# run() {\nfunction run() {\n :\n}\n'
    assert [(x.name,x.line_start,x.line_end) for x in extractors.ShellExtractor().extract('s.sh',source)]==[('run',2,4)]
    source='function ns::run{() {\n :\n}\nfunction ns::run() {\n :\n}\n'
    assert [(x.name,x.line_start) for x in extractors.ShellExtractor().extract('s.sh',source)]==[('ns::run',4)]


def test_existing_literal_heredoc_limitation_is_not_silently_fixed():
    source="cat <<'DOC'\nrun() { :; }\nDOC\nrun() { :; }\n"
    # This quality limitation remains: the mapper still sees a literal ghost.
    assert [(x.name,x.line_start) for x in extractors.ShellExtractor().extract('s.sh',source)]==[('run',2),('run',4)]


def test_other_names_between_redefinitions_keep_physical_order():
    source='run() {\n :\n}\nhelper() {\n :\n}\nrun() {\n :\n}\n'
    for items in (extractors.ShellExtractor().extract('s.sh',source),
                  extractors.extract_functions('s.sh','shell',source)):
        assert [(x.name,x.line_start,x.line_end) for x in items]==[
            ('run',1,3),('helper',4,6),('run',7,9)]
