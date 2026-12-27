"""Defaulted C++ scalar names retain original parameter-to-argument slots.

Only inert source parsing and the public prompt-context summary APIs are used;
no C++ execution, compilation, pointer model or suppression consumer is needed.
"""
from pathlib import Path
import pytest
from core.analysis import taint_approx as approx


def _extract(source):
    root=Path(__file__).resolve().parents[3]
    assert Path(approx.__file__).resolve()==root/'core/analysis/taint_approx.py'
    result=approx.extract_taint_approx_cpp(source)
    assert 'wrapper' in result, 'original retained C++ grammar must produce the source function'
    return result


@pytest.mark.parametrize('default',['1','LIMIT','choose()'])
def test_original_cpp_defaulted_scalar_parameter_maps_its_own_name_not_default(default):
    source='const int LIMIT=1; int choose();\nvoid wrapper(int prefix, int count='+default+') { malloc(count); }\n'
    result=_extract(source)['wrapper']
    assert result.params==['prefix','count']
    assert result.direct_flows=={1:[('malloc',0)]}
    assert result.dangerous_flows=={1:[('malloc',0)]}
    assert result.has_dangerous_param(1) is True
    assert result.has_dangerous_param(0) is False
    assert result.has_opaque_flow is False
    assert result.to_dict()['params']==['prefix','count']
    assert result.to_dict()['direct_flows']=={'1':[('malloc',0)]}


def test_all_defaulted_parameters_keep_declaration_order_not_default_identifier_identity():
    result=_extract('const int count=1;\nvoid wrapper(int first=count,int last=2){ helper(last,first); }\n')['wrapper']
    assert result.params==['first','last']
    assert result.direct_flows=={1:[('helper',0)],0:[('helper',1)]}
    assert result.dangerous_flows=={}


def test_existing_plain_scalar_and_c_summary_remain_unchanged():
    source='void wrapper(int count){ malloc(count); }\n'
    cpp=_extract(source)['wrapper']
    c=approx.extract_taint_approx_c(source)
    assert 'wrapper' in c, 'original retained C grammar required'
    assert cpp.to_dict()==c['wrapper'].to_dict()
    assert cpp.params==['count'] and cpp.dangerous_flows=={0:[('malloc',0)]}


def test_default_argument_itself_is_not_a_function_body_flow():
    source='int choose(int);\nvoid wrapper(int count=choose(1)){ ordinary(); }\n'
    summary=_extract(source)['wrapper']
    assert summary.params==['count']
    assert summary.direct_flows=={} and summary.dangerous_flows=={}
    assert summary.has_any_dangerous() is False


def test_original_transitive_consumer_follows_actual_defaulted_parameter_slot():
    source='void relay(int size=1){ malloc(size); }\nvoid wrapper(int count=2){ relay(count); }\n'
    summaries=_extract(source)
    assert summaries['relay'].params==['size']
    per_function={approx.function_key('sample.cpp',name):summary for name,summary in summaries.items()}
    original=approx.compute_transitive_taint(per_function)
    paths=original[approx.function_key('sample.cpp','wrapper')].param_sinks[0]
    assert [(p.hops,p.sink_name,p.sink_arg) for p in paths]==[
        (['sample.cpp:wrapper','relay','malloc'],'malloc',0)]
    assert 'param index 0 reaches dangerous sink `malloc`' in approx.format_transitive_taint(
        original[approx.function_key('sample.cpp','wrapper')])


def test_unnamed_defaulted_scalar_keeps_unknown_placeholder():
    summary=_extract('void wrapper(int=1){ ordinary(); }\n')['wrapper']
    assert summary.params==['<unnamed:0>']
    assert summary.direct_flows=={} and summary.dangerous_flows=={}


def test_original_owned_file_loader_produces_the_summary_join_keys(tmp_path):
    from core.audit.loaders import _build_taint_approx

    path=tmp_path/'sample.cpp'
    source='void relay(int size=1){ malloc(size); }\nvoid wrapper(int count=2){ relay(count); }\n'
    path.write_text(source,encoding='utf-8')
    per_function=_build_taint_approx(tmp_path)
    assert per_function is not None
    assert sorted(per_function)==['sample.cpp:relay','sample.cpp:wrapper']
    assert per_function['sample.cpp:wrapper'].params==['count']
    assert per_function['sample.cpp:wrapper'].direct_flows=={0:[('relay',0)]}
    paths=approx.compute_transitive_taint(per_function)['sample.cpp:wrapper'].param_sinks[0]
    assert [(p.hops,p.sink_name,p.sink_arg) for p in paths]==[
        (['sample.cpp:wrapper','relay','malloc'],'malloc',0)]
    assert path.read_bytes()==source.encode('utf-8')
