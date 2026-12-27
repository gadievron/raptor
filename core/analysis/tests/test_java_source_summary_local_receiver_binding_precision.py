"""Local receiver bindings cannot borrow a frozen field's source proof."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import java_source_summaries as stage


@pytest.fixture(autouse=True)
def _original_source_and_native_parser():
    root=Path(__file__).resolve().parents[3]
    actual=Path(stage.__file__).resolve()
    assert actual==root/'core/analysis/java_source_summaries.py'
    pins=tuple(os.environ.get(key) for key in ('ANALYSIS_SOURCE_LOCAL_ROOT','ANALYSIS_SOURCE_LOCAL_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial source-local diagnostic pins'
        assert Path(pins[0]).resolve()==root
        assert hashlib.sha256(actual.read_bytes()).hexdigest()==pins[1]
    assert stage._parser() is not None, 'original retained Java grammar required'


def _source(method):
    return ('package example;\nimport javax.servlet.http.HttpServletRequest;\n'
            'class C {\n private HttpServletRequest req;\n'
            ' C(HttpServletRequest source) { this.req=source; }\n'
            + method + '\n}\n')


def _derive(source):
    tree=stage._parser().parse(source.encode('utf-8'))
    assert not tree.root_node.has_error, source
    result=stage._derive_source_summaries(source)
    summaries={(s.owner,s.name):s for s in result.summaries}
    rows=stage.rows_from_source_summaries(result.summaries)
    return result,summaries,rows


@pytest.mark.parametrize('method', ['getParameter','getHeader','getQueryString'])
def test_local_null_request_receiver_does_not_inherit_same_name_field_model(method):
    args='"q"' if method!='getQueryString' else ''
    source=_source(' String read() { HttpServletRequest req=null; return req.'+method+'('+args+'); }')
    result,summaries,rows=_derive(source)
    assert ('C','read') not in summaries
    assert not any(row.type_name=='C' and row.name=='read' for row in rows)
    assert result.refusals.get('source_receiver_local_override',0)>0


@pytest.mark.parametrize('access',['req','this.req'])
def test_genuine_constructor_frozen_field_model_retains_actual_binding(access):
    _result,summaries,rows=_derive(_source(' String read() { return '+access+'.getParameter("q"); }'))
    assert summaries[('C','read')].via=='field'
    assert len(rows)==1 and rows[0].namespace=='example' and rows[0].type_name=='C'
    assert rows[0].name=='read' and rows[0].access_output=='ReturnValue'


def test_explicit_this_field_survives_same_name_local_shadow():
    _result,summaries,rows=_derive(_source(' String read() { HttpServletRequest req=null; return this.req.getParameter("q"); }'))
    assert summaries[('C','read')].via=='field'
    assert len(rows)==1 and rows[0].name=='read'


def test_unrelated_local_and_typed_source_parameter_keep_original_models():
    source=_source(' String fieldRead() { String note="local"; return req.getParameter("q"); }\n'
                   ' String paramRead(HttpServletRequest source) { return source.getHeader("q"); }')
    _result,summaries,rows=_derive(source)
    assert summaries[('C','fieldRead')].via=='field'
    assert summaries[('C','paramRead')].via=='param'
    assert {row.name for row in rows}=={'fieldRead','paramRead'}


def test_null_composition_and_mutable_field_refusals_remain():
    source=('package example;\nimport javax.servlet.http.HttpServletRequest;\n'
            'final class C { String source(HttpServletRequest req) { return req.getParameter("q"); } '
            'String caller() { return source(null); } }\n')
    _result,summaries,rows=_derive(source)
    assert ('C','source') in summaries and ('C','caller') not in summaries
    assert {row.name for row in rows}=={'source'}
    source=_source(' void swap(HttpServletRequest other) { this.req=other; }\n'
                   ' String read() { return req.getParameter("q"); }')
    _result,summaries,rows=_derive(source)
    assert ('C','read') not in summaries and not rows


_OTHER = '\nclass Other { String getParameter(String q) { return "safe"; } }\n'


def test_foreign_formal_receiver_cannot_borrow_same_name_frozen_field():
    source=_source(' String read(Other req) { return req.getParameter("q"); }')+_OTHER
    result,summaries,rows=_derive(source)
    assert ('C','read') not in summaries
    assert not any(row.type_name=='C' and row.name=='read' for row in rows)
    assert result.refusals.get('source_receiver_local_override',0)>0


def test_explicit_this_field_survives_foreign_same_name_formal():
    source=_source(' String read(Other req) { return this.req.getParameter("q"); }')+_OTHER
    _result,summaries,rows=_derive(source)
    assert summaries[('C','read')].via=='field'
    assert any(row.type_name=='C' and row.name=='read' for row in rows)


def test_request_typed_same_name_formal_keeps_its_own_parameter_proof():
    source=_source(' String read(HttpServletRequest req) { return req.getParameter("q"); }')
    _result,summaries,rows=_derive(source)
    assert summaries[('C','read')].via=='param'
    assert len(rows)==1 and rows[0].name=='read'
