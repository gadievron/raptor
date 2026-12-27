"""One faithful native text-block layout, not general indentation decoding."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _original_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_TEXT_BLOCK_ROOT', 'ANALYSIS_TEXT_BLOCK_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial text-block diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, members=''):
    prefix = 'class C {\n' + members + 'void m() {\n'
    source = prefix + 'Object result = ' + expression + ';\n} }\n'
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    line = prefix.count('\n') + 1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified
        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(line, 'result') is None
        return index, None
    rhs = index.rhs_at(line, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _block(body):
    return '"""\n' + body + '"""'


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


@pytest.mark.parametrize('body', ['', '\n', 'alpha\n', 'alpha\nbeta\n', '  alpha\n beta\n', 'a\n\nb\n'])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_text_block_has_exact_zero_margin_content(body, allow):
    expression = _block(body)
    index, rhs = _index(expression)
    assert rhs is not None and rhs.type == 'string_literal'
    assert rhs.end_point[1] == 3
    actual = folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)
    assert type(actual) is str and actual == body


def test_original_string_content_length_and_primitive_predicate_consumers():
    expression = _block('a\nb\n')
    assert _fold(expression + '.length()') == 4
    assert _fold(expression + '.equals("a\\nb\\n")') is True
    assert _fold(expression + '.substring(2)') == 'b\n'
    assert _fold(expression + '.equals("a\\nb\\n") ? 7 : 9') == 7
    assert _fold(expression + ' == "a\\nb\\n"') is folder.REFUSE
    assert _fold(expression + ' != ' + expression) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '""" \na\n"""', '"""\na"""', '"""\na\n  """',
    '"""\na \n"""', '"""\n \n"""', '"""\n\ta\n"""',
    '"""\r\na\r\n"""', '"""\na\r\n"""',
    '"""\né\n"""', '"""\na"b\n"""', '"""\na\'b\n"""',
    '"""\na\\n\n"""', '"""\na\\s\n"""',
])
@pytest.mark.parametrize('allow', [False, True])
def test_outside_closed_layout_remains_unknown(expression, allow):
    assert _fold(expression, allow=allow) is folder.REFUSE


def test_decoded_payload_and_complete_source_caps_are_separate():
    body = 'a' * 4095 + '\n'
    assert _fold(_block(body)) == body
    assert _fold(_block(body + '\n')) is folder.REFUSE
    assert _fold(_block('a\n'), members=' ' * 65537) is folder.REFUSE
    assert _fold(_block('a\n'), members='// raw \\u000a\n') is folder.REFUSE


def test_complete_native_source_is_required_even_for_raw_literal_fold():
    source = 'class C {\n// raw \\u000a\nvoid m() {\nObject result = ' + _block('safe\n') + ';\n} }\n'
    parser = folder._parser()
    assert parser is not None
    tree = parser.parse(source.encode('utf-8'))
    assert not tree.root_node.has_error
    pending = [tree.root_node]
    literals = []
    while pending:
        node = pending.pop()
        if node.type == 'string_literal':
            literals.append(node)
        pending.extend(node.named_children)
    assert len(literals) == 1 and literals[0].text == _block('safe\n').encode('utf-8')
    assert folder.fold_expr(literals[0], lambda _name, _depth: 'forged') is folder.REFUSE


def test_ordinary_string_char_and_existing_escape_semantics_unchanged():
    assert _fold('"ordinary"') == 'ordinary'
    assert _fold('"a\\nb\\n"') == 'a\nb\n'
    assert _fold('"\\141"') == 'a'
    char = _fold("'x'")
    assert isinstance(char, folder._JavaChar) and char == 'x'
    index, rhs = _index(_block('literal\n'))
    # The constant is authenticated by the unmodified complete native tree,
    # independently of any name callback; no binding oracle is consulted.
    assert folder.fold_expr(rhs, lambda _name, _depth: 'forged') == 'literal\n'
