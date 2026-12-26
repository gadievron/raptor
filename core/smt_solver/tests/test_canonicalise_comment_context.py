"""Protected comments retain the normalizer's cast and call context."""

import pytest

from core.smt_solver.canonicalise import canonicalise


@pytest.mark.parametrize(('text', 'expected'), [
    ('(Type/*tag*/) equals (1)', '(Type/*tag*/) equals (1)'),
    ('(Type/*tag*/) equals -1', '(Type/*tag*/) equals -1'),
    ('(unsigned /*tag*/ int) below (value)', '(unsigned /*tag*/ int) below (value)'),
    ('(/*tag*/Type) equals + 1', '(/*tag*/Type) equals + 1'),
    ('(Type/* ) equals ( */) equals (1)', '(Type/* ) equals ( */) equals (1)'),
    ('call(value/*tag*/) equals -1', 'call(value/*tag*/) == -1'),
    ('call/*tag*/(value) equals -1', 'call/*tag*/(value) == -1'),
    ('/* x equals y */ flag equals 1', '/* x equals y */ flag == 1'),
    ('x /*tag*/ equals 1', 'x /*tag*/ equals 1'),
    ('x equals R"tag(text equals y)tag"', 'x equals R"tag(text equals y)tag"'),
    ('(x equals y/*tag*/) equals (1)', '(x == y/*tag*/) == (1)'),
    ('(Type) equals (1)', '(Type) equals (1)'),
    ('call(value) equals -1', 'call(value) == -1'),
    ('("Type") equals (1)', '("Type") == (1)'),
    ('(Type/*tag*/) is equal to (1)', '(Type/*tag*/) == (1)'),
    ('x equals/*tag*/ 1', 'x equals/*tag*/ 1'),
    ('(Type/*tag\nmore*/) equals (1)', '(Type/*tag\nmore*/) == (1)'),
], ids=[
    'cast-comment-name',
    'cast-comment-unary',
    'cast-comment-builtin',
    'cast-comment-leading',
    'cast-comment-parentheses',
    'call-comment-argument',
    'call-comment-callee',
    'comment-content-preserved',
    'do-not-bridge-comments',
    'raw-literal-operand-boundary',
    'nested-alias-comment',
    'unchanged-cast',
    'unchanged-call',
    'literal-parentheses-not-cast',
    'long-alias-before-comment-context',
    'comment-prevents-phrase-bridge',
    'comment-linebreak-retained',
])
def test_comment_context_preserves_cast_policy(text, expected):
    once = canonicalise(text)
    assert once == expected
    assert canonicalise(once) == expected
