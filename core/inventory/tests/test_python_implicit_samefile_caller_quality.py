"""Anonymous execution scopes preserve raw calls without named-body exact edges."""
import copy
from pathlib import Path
import pytest
from core.inventory import call_graph as producer
from core.inventory.extractors import PythonExtractor
from core.analysis import package_callgraph as package


def test_original_module_origins():
    root = Path(__file__).resolve().parents[3]
    assert Path(producer.__file__).resolve() == root/'core/inventory/call_graph.py'
    assert Path(package.__file__).resolve() == root/'core/analysis/package_callgraph.py'


def _build(source):
    records = []
    raw_client = None
    for path, text in [('worker.py', 'def run():\n    return 1\n'), ('client.py', source)]:
        raw = producer.extract_call_graph_python(text).to_dict()
        restored = producer.FileCallGraph.from_dict(copy.deepcopy(raw)).to_dict()
        assert restored == raw
        if path == 'client.py':
            raw_client = raw
        records.append({'path':path, 'language':'python',
                        'items':[item.to_dict() for item in PythonExtractor().extract(path, text)],
                        'call_graph':restored})
    payload = {'files':records}
    before = copy.deepcopy(payload)
    graph = package.build_package_callgraph(payload)
    assert payload == before
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges == graph.edges
    nodes = {node.node_id:node for node in graph.nodes}
    edges = [(nodes[edge.src].name, nodes[edge.dst].file_path,
              nodes[edge.dst].name, edge.lines, edge.tier)
             for edge in graph.edges]
    return raw_client, graph, edges



@pytest.mark.parametrize('expression', [
    'lambda: helper()', '(helper() for x in ())',
    '[helper() for x in ()]', '{helper() for x in ()}',
    '{x: helper() for x in ()}', '(x for x in () if helper())',
    '(x for x in () for y in helper())',
])
def test_samefile_implicit_calls_cannot_take_bare_name_exact_fallback(expression):
    source='def helper():\n    return ()\ndef outer():\n    lazy = '+expression+'\n'
    raw, graph, edges=_build(source)
    assert raw['imports']=={}
    assert raw['calls']==[{'line':4,'chain':['helper'],'caller':'outer'}]
    assert raw['scoped_import_calls']==[{'call_index':0,'line':4,'chain':['helper'],
        'caller':'outer','import_target':''}]
    assert edges==[]
    assert any(site.file_path=='client.py' and site.line==4 and site.chain==('helper',)
               for site in graph.unresolved_calls)


@pytest.mark.parametrize('expression', ['lambda value=helper(): helper()',
    '(helper() for x in helper())', '[helper() for x in helper()]'])
def test_eager_lambda_default_and_first_iterable_keep_only_their_real_body_edge(expression):
    raw, graph, edges=_build('def helper():\n    return ()\ndef outer():\n    lazy = '+expression+'\n')
    assert len(raw['calls'])==2
    assert all(call=={'line':4,'chain':['helper'],'caller':'outer'} for call in raw['calls'])
    assert [row['call_index'] for row in raw['scoped_import_calls']]==[0 if expression.startswith('(') or expression.startswith('[') else 1]
    assert raw['scoped_import_calls'][0]['import_target']==''
    assert edges==[('outer','client.py','helper',(4,),package.TIER_RESOLVED_STATIC)]
    assert any(site.line==4 and site.chain==('helper',) for site in graph.unresolved_calls)


@pytest.mark.parametrize('prefix,name', [('', 'helper'),('from worker import run\n','run'),
    ('from worker import run\n','copied')])
def test_import_copy_and_samefile_lazy_calls_all_unknown_with_eager_sibling_preserved(prefix,name):
    local='def helper():\n    return ()\n' if name=='helper' else ''
    copy_line='    copied = run\n' if name=='copied' else ''
    source=prefix+local+'def outer():\n'+copy_line+'    lazy = lambda: '+name+'()\n    '+name+'()\n'
    raw, graph, edges=_build(source)
    line=len((prefix+local+'def outer():\n'+copy_line).splitlines())+1
    assert any(call['line']==line and call['chain']==[name] for call in raw['calls'])
    assert any(row['line']==line and row['import_target']=='' for row in raw['scoped_import_calls'])
    assert all(line not in edge[3] for edge in edges)
    assert any(site.line==line and site.chain==(name,) for site in graph.unresolved_calls)
    if name == 'copied':
        # The existing copy protocol admits a preceding direct from-import
        # in this function frame, not a copy of an enclosing module import.
        assert edges == []
        assert any(row['line']==line+1 and row['chain']==['copied']
                   and row['caller']=='outer' and row['import_target']==''
                   for row in raw['scoped_import_calls'])
        assert any(site.file_path=='client.py' and site.line==line+1
                   and site.chain==('copied',) for site in graph.unresolved_calls)
    else:
        assert any(line+1 in edge[3] for edge in edges)


def test_nested_anonymous_default_inside_deferred_body_does_not_restore_named_owner():
    raw, graph, edges=_build('def helper():\n    return 1\ndef outer():\n'
        '    lazy = lambda: (lambda value=helper(): value)\n')
    assert raw['calls']==[{'line':4,'chain':['helper'],'caller':'outer'}]
    assert raw['scoped_import_calls'][0]['import_target']==''
    assert edges==[]
    assert any(site.line==4 for site in graph.unresolved_calls)


def test_homonym_named_body_and_ordinary_calls_keep_existing_static_contract():
    source='def helper():\n    return 1\ndef outer():\n    def helper():\n        return 2\n    helper()\n'
    raw, graph, edges=_build(source)
    assert raw['calls']==[{'line':6,'chain':['helper'],'caller':'outer'}]
    assert edges==[('outer','client.py','helper',(6,),package.TIER_RESOLVED_STATIC)]
    assert graph.unresolved_calls==()


def test_cap_loss_cannot_restore_an_exact_samefile_edge(monkeypatch):
    monkeypatch.setattr(producer,'_SCOPED_IMPORT_CALL_CAP',1)
    raw, graph, edges=_build('def helper():\n    return 1\ndef outer():\n'
        '    lazy = lambda: (helper(), helper())\n')
    assert len(raw['calls'])==2
    assert len(raw['scoped_import_calls'])==1
    assert raw['scoped_import_loss'] is True
    assert edges==[]
    assert any(site.line==4 for site in graph.unresolved_calls)


def test_module_lazy_raw_caller_key_is_omitted_but_scoped_owner_is_explicit_null():
    raw, graph, edges=_build('def helper():\n    return 1\nlazy = lambda: helper()\n')
    assert raw['calls']==[{'line':3,'chain':['helper']}]
    assert 'caller' not in raw['calls'][0]
    assert raw['scoped_import_calls']==[{'call_index':0,'line':3,'chain':['helper'],
        'caller':None,'import_target':''}]
    assert edges==[]
    assert any(site.file_path=='client.py' and site.line==3 and site.chain==('helper',)
               for site in graph.unresolved_calls)


def test_ordinary_imported_and_samefile_named_body_remain_exact():
    raw, graph, edges=_build('from worker import run\ndef helper():\n    return 1\n'
        'def outer():\n    helper()\n    run()\n')
    assert raw['calls']==[{'line':5,'chain':['helper'],'caller':'outer'},
                         {'line':6,'chain':['run'],'caller':'outer'}]
    assert set(edges)=={('outer','client.py','helper',(5,),package.TIER_RESOLVED_STATIC),
                        ('outer','worker.py','run',(6,),package.TIER_RESOLVED_STATIC)}
    assert graph.unresolved_calls==()
