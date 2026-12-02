"""Name-free comprehension headers preserve lexical cells without evaluating annotations."""

import ast
import types
import sys

import pytest

from core.analysis.interproc import _param_cleanly_sanitized
from core.analysis.python_module_callgraph import build_python_module_callgraph
from core.analysis.taint_summaries import (
    _bounded_body_expression_loads,
    _literal_header_annotation,
    build_taint_summaries,
)


ANNOTATIONS = ['[0 for item in ()]', '{0 for item in ()}', '{0:1 for item in ()}',
               '(0 for item in ())', '[0 for raw in ()]',
               '[[0 for inner in ()] for outer in ()]', '[0 for left,right in ()]',
               '[0 for [left,right] in ()]', '[0 for left,*right in ()]',
               '[0 for left in () for right in () if True]',
               'f"{[0 for item in ()]}"', 't"{[0 for item in ()]}"']


def source_for(annotation, body='return raw', deep=False, future=False, returns=False, header=None):
    if 't"' in annotation and not hasattr(ast, 'TemplateStr'):
        pytest.skip('Template strings require Python 3.14')
    prefix = ['from __future__ import annotations'] if future else []
    lines = prefix + ['def handle(raw):', '    def nested():']
    indent = '        '
    if deep:
        lines.append(indent + 'def middle():')
        indent += '    '
    signature = f'leaf() -> {annotation}' if returns else f'leaf(value: {annotation})'
    if header is not None:
        signature = f'leaf({header})'
    lines.append(indent + f'def {signature}:')
    lines.extend(indent + '    ' + line for line in body.splitlines())
    lines.append(indent + 'return leaf')
    if deep:
        lines.append('        return middle')
    lines.append('    return nested')
    return '\n'.join(lines) + '\n'


def summarise(source):
    code = compile(source, '<comprehension-header>', 'exec', dont_inherit=True)
    graph = build_python_module_callgraph(source)
    assert graph is not None
    return code, build_taint_summaries(graph, source)


@pytest.mark.parametrize('annotation', ANNOTATIONS)
@pytest.mark.parametrize('future', [False, True], ids=['ordinary', 'future'])
@pytest.mark.parametrize('deep', [False, True], ids=['root', 'child'])
@pytest.mark.parametrize('returns', [False, True], ids=['parameter', 'return'])
def test_name_free_comprehension_headers_preserve_body_cells(annotation, future, deep, returns):
    code, summaries = summarise(source_for(annotation, deep=deep, future=future, returns=returns))
    outer = next(c for c in code.co_consts if isinstance(c, types.CodeType) and c.co_name == 'handle')
    nested = next(c for c in outer.co_consts if isinstance(c, types.CodeType) and c.co_name == 'nested')
    # CPython 3.13 evaluates ordinary annotations in the enclosing
    # scope: its inlined comprehension target creates a local cell.
    # 3.14 defers annotation evaluation in a separate scope. This is
    # compiler metadata, not an exemption from the taint refusal below.
    shadows_in_313 = (not future and sys.version_info < (3, 14)
                      and annotation in ['[0 for raw in ()]'])
    if shadows_in_313:
        owner = (next(c for c in nested.co_consts
                      if isinstance(c, types.CodeType) and c.co_name == 'middle')
                 if deep else nested)
        assert 'raw' in owner.co_cellvars
        assert 'raw' not in nested.co_freevars
    else:
        assert 'raw' in nested.co_freevars
    assert summaries['handle'].summary_unknown


@pytest.mark.parametrize('annotation', ANNOTATIONS)
@pytest.mark.parametrize('future', [False, True], ids=['ordinary', 'future'])
def test_comprehension_header_has_no_name_reads_with_clean_body(annotation, future):
    code, summaries = summarise(source_for(annotation, body='return 0', future=future))
    outer = next(c for c in code.co_consts if isinstance(c, types.CodeType) and c.co_name == 'handle')
    nested = next(c for c in outer.co_consts if isinstance(c, types.CodeType) and c.co_name == 'nested')
    assert 'raw' not in nested.co_freevars
    assert not summaries['handle'].summary_unknown


@pytest.mark.parametrize('future', [False, True], ids=['ordinary', 'future'])
@pytest.mark.parametrize('header,body,captures', [
    ('value: [0 for item in ()] = raw', 'return 0', True),
    ('raw: [0 for raw in ()]', 'return raw', False),
    ('value: {0:1 for item in ()} = (raw := 0)', 'return raw', False),
])
def test_defaults_and_binding_masks_remain_unchanged(header, body, captures, future):
    code, summaries = summarise(source_for('0', header=header, body=body, future=future))
    outer = next(c for c in code.co_consts if isinstance(c, types.CodeType) and c.co_name == 'handle')
    nested = next(c for c in outer.co_consts if isinstance(c, types.CodeType) and c.co_name == 'nested')
    assert ('raw' in nested.co_freevars) is captures
    assert summaries['handle'].summary_unknown is captures


def test_name_free_comprehension_header_keeps_caller_raw_flow():
    source = source_for('[0 for item in ()]').replace('def handle(raw):', 'def helper(raw):')
    _, summaries = summarise('import html\n' + source
                            + 'def handle(raw):\n    return html.escape(raw) + helper(raw)\n')
    assert summaries['helper'].summary_unknown
    assert summaries['handle'].param_taints_return(0)
    assert not _param_cleanly_sanitized(summaries['handle'], 0, {'html.escape'})


@pytest.mark.parametrize('annotation', ['[raw for item in ()]', '[0 for item in raw]', '[0 for item in () if raw]',
                                     '[0 for item in () for other in raw]', '{raw:0 for item in ()}',
                                     '{0:raw for item in ()}'])
@pytest.mark.parametrize('future', [False, True], ids=['ordinary', 'future'])
def test_dynamic_comprehension_header_mode_boundary_stays_excluded(annotation, future):
    source = source_for(annotation, body='return 0', future=future)
    code, _ = summarise(source)
    outer = next(c for c in code.co_consts if isinstance(c, types.CodeType) and c.co_name == 'handle')
    nested = next(c for c in outer.co_consts if isinstance(c, types.CodeType) and c.co_name == 'nested')
    assert ('raw' in nested.co_freevars) is (not future)
    assert _bounded_body_expression_loads(ast.parse(source).body[-1].body[0].body) is None


@pytest.mark.parametrize('annotation', ['[0 for obj.attr in ()]',
                                     '[0 for obj[0] in ()]', '[0 for item in invoke()]',
                                     '1+[0 for item in ()]'])
def test_name_reads_address_targets_and_calls_stay_excluded(annotation):
    compile(source_for(annotation), '<excluded-comprehension-header>', 'exec', dont_inherit=True)
    assert not _literal_header_annotation(ast.parse(annotation, mode='eval').body)


@pytest.mark.parametrize('flag', [False, True, 1, 2])
def test_synthetic_async_flags_stay_excluded(flag):
    # Synthetic controls: parsed async forms are outside this annotation grammar.
    expression = ast.parse('[0 for item in ()]', mode='eval').body
    expression.generators[0].is_async = flag
    assert not _literal_header_annotation(expression)


def test_synthetic_generator_and_binding_shapes_stay_excluded():
    # Synthetic malformed AST controls, not compiler-accepted source witnesses.
    assert not _literal_header_annotation(ast.ListComp(elt=ast.Constant(0), generators=[]))
    targets = [ast.Name(id='item', ctx=ast.Load()),
               ast.Tuple(elts=[ast.Name(id='item', ctx=ast.Store())], ctx=ast.Load()),
               ast.Starred(value=ast.Name(id='item', ctx=ast.Store()), ctx=ast.Store()),
               ast.Tuple(elts=[ast.Starred(value=ast.Name(id='a', ctx=ast.Store()), ctx=ast.Store()),
                               ast.Starred(value=ast.Name(id='b', ctx=ast.Store()), ctx=ast.Store())],
                         ctx=ast.Store())]
    for target in targets:
        expression = ast.parse('[0 for item in ()]', mode='eval').body
        expression.generators[0].target = target
        assert not _literal_header_annotation(expression)
