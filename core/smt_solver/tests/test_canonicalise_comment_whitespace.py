"""Outer code trimming preserves protected line-comment tails."""

import pytest

from core.smt_solver.canonicalise import canonicalise


@pytest.mark.parametrize(('text', 'expected'), [
    ('Value equals 1 // keep  ', 'Value == 1 // keep  '),
    ('Value equals 1 // keep\t\t', 'Value == 1 // keep\t\t'),
    ('// keep  \t', '// keep  \t'),
    (' \t// keep  \t', '// keep  \t'),
    ('Value equals 1 // keep  \t\n  ', 'Value == 1 // keep  \t'),
    ('Value equals 1 // keep\t\r\n \t', 'Value == 1 // keep\t'),
    (' \tValue equals 1 \t', 'Value == 1'),
    (' \t\n\r ', ''),
    (' Value equals 1 /* keep  \t */ \t', 'Value == 1 /* keep  \t */'),
    (' \t" keep  \t " \n', '" keep  \t "'),
    (' R"tag( keep  \t )tag" \n', 'R"tag( keep  \t )tag"'),
    ('Value equals 1 // keep  \t\n Next equals 2  ', 'Value == 1 // keep  \t\n Next == 2'),
    ('Value equals 1 // keep', 'Value == 1 // keep'),
    ('(x equals y/*tag*/) equals (1) // keep  \t', '(x == y/*tag*/) == (1) // keep  \t'),
    ('(Type/*tag*/) equals (1) // keep  \t', '(Type/*tag*/) equals (1) // keep  \t'),
    ('call/*tag*/(value) equals -1 // keep  \t', 'call/*tag*/(value) == -1 // keep  \t'),
], ids=[
    'eof-line-comment-spaces',
    'eof-line-comment-tabs',
    'comment-only-tail',
    'trim-leading-code-before-comment',
    'trim-final-newline-code',
    'trim-final-crlf-code',
    'trim-code-only',
    'trim-blank-code',
    'block-comment-tail',
    'quoted-literal-tail',
    'raw-literal-tail',
    'interior-line-comment',
    'line-comment-no-tail',
    'nested-alias-comment-context',
    'cast-comment-context',
    'call-comment-context',
])
def test_comment_tail_bytes_survive_outer_code_trimming(text, expected):
    once = canonicalise(text)
    assert once == expected
    assert canonicalise(once) == expected
