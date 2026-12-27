"""Native private-name method visibility; no new member-name admission."""
import copy
import hashlib
import os
from pathlib import Path
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file

@pytest.fixture(autouse=True)
def _origin():
    root=Path(__file__).resolve().parents[3]
    actual=Path(extractors.__file__).resolve()
    assert actual==root/'core/inventory/extractors.py'
    pins=tuple(os.environ.get(k) for k in ('ANALYSIS_PRIVATE_NAME_ROOT','ANALYSIS_PRIVATE_NAME_SHA256'))
    if any(v is not None for v in pins):
        assert all(pins), 'partial private-name diagnostic pins'
        assert Path(pins[0]).resolve()==root
        assert hashlib.sha256(actual.read_bytes()).hexdigest()==pins[1]

def _native(language,source):
    ex=extractors.TreeSitterExtractor(language)
    assert ex.parser is not None, 'original retained JS/TS grammar required'
    tree=ex.parser.parse(source.encode('utf-8'))
    assert not tree.root_node.has_error,source
    return ex,tree

@pytest.mark.parametrize('language,suffix',[('javascript','.js'),('typescript','.ts')])
@pytest.mark.parametrize('header',['#hidden()','static #hidden()','get #hidden()'])
def test_original_native_and_factory_private_name_visibility(language,suffix,header):
    source='class C {\n '+header+' { return 1; }\n visible() { return 2; }\n}\n'
    ex,_tree=_native(language,source)
    for items in (ex.extract('s'+suffix,source),extractors.extract_functions('s'+suffix,language,source)):
        methods={x.name:x for x in items if x.metadata and x.metadata.class_name=='C'}
        assert methods['#hidden'].metadata.visibility=='private'
        assert methods['visible'].metadata.visibility=='public'
        assert (methods['#hidden'].line_start,methods['#hidden'].line_end)==(2,2)
        for item in methods.values():
            value=item.to_dict()
            assert extractors.FunctionInfo.from_dict(copy.deepcopy(value)).to_dict()==value

def test_existing_typescript_keyword_and_default_visibility():
    source='class C {\n private hidden() {}\n protected guarded() {}\n public shown() {}\n plain() {}\n #secret() {}\n}\n'
    ex,_tree=_native('typescript',source)
    assert {x.name:x.metadata.visibility for x in ex.extract('s.ts',source) if x.metadata and x.metadata.class_name=='C'}=={'hidden':'private','guarded':'protected','shown':'public','plain':'public','#secret':'private'}

@pytest.mark.parametrize('language,suffix',[('javascript','.js'),('typescript','.ts')])
def test_original_builder_records_visibility_and_physical_rows(tmp_path,language,suffix):
    source='class C {\n #hidden() { return 1; }\n visible() { return 2; }\n}\n'
    _native(language,source)
    path=tmp_path/('sample'+suffix)
    path.write_bytes(source.encode('utf-8'))
    record=_process_single_file(path,tmp_path,[],skip_generated=False)
    assert record is not None and record['language']==language
    assert record['sha256']==hashlib.sha256(source.encode('utf-8')).hexdigest()
    methods={x['name']:x for x in record['items'] if x.get('kind')=='function' and x.get('metadata',{}).get('class_name')=='C'}
    assert methods['#hidden']['metadata']['visibility']=='private'
    assert methods['visible']['metadata']['visibility']=='public'
    assert (methods['#hidden']['line_start'],methods['#hidden']['line_end'])==(2,2)
    assert path.read_bytes()==source.encode('utf-8')

@pytest.mark.parametrize('language',['javascript','typescript'])
@pytest.mark.parametrize('name',["['#quoted']",'"#quoted"'])
def test_actual_computed_and_quoted_name_kind_is_not_private(language,name):
    source='class C { '+name+'() { return 1; } }\n'
    ex,tree=_native(language,source)
    pending=[tree.root_node]
    methods=[]
    while pending:
        node=pending.pop()
        if node.type=='method_definition':methods.append(node)
        pending.extend(node.named_children)
    assert len(methods)==1
    field=methods[0].child_by_field_name('name')
    assert field is not None and field.type!='private_property_identifier'
    assert ex._ts_member_visibility(methods[0])=='public'
    # Helper-only control; no new quoted/computed FunctionInfo row is claimed.
    assert all(x.metadata.visibility!='private' for x in ex.extract('s.ts',source) if x.metadata)
