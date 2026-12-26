"""Strict integer-atom boundaries through original legacy extraction APIs.

These host-string tests make no solver queries or source-language claims.
Expected atoms are literal observations, not a copied tokenizer/parser.
"""
import json

import pytest
from core.audit import condition_smt
from core.audit.condition_extraction import GuardCondition
from core.audit.guard_integer_constraints import integer_conjunction


@pytest.mark.parametrize("text,constants,expected", [
    pytest.param('x <= 1and(y >= 0)', {}, None, id='decimal-and-parenthesized'),
    pytest.param('x <= -1and y >= 0', {}, None, id='negative-decimal-and'),
    pytest.param('x <= 0and(y >= 0)', {}, None, id='zero-and'),
    pytest.param('x<=1and y>=0', {}, None, id='decimal-and-spaced-tail'),
    pytest.param('x<=1 and(y>=0)', {}, [('x', '<=', 1), ('y', '>=', 0)], id='and-after-whitespace'),
    pytest.param('(x<=1)and(y>=0)', {}, [('x', '<=', 1), ('y', '>=', 0)], id='and-after-close-paren'),
    pytest.param('x<=1&&(y>=0)', {}, [('x', '<=', 1), ('y', '>=', 0)], id='symbolic-conjunction'),
    pytest.param('x<=-1 and(y>=0)', {}, [('x', '<=', -1), ('y', '>=', 0)], id='negative-spaced-and'),
    pytest.param('x>=-0x10 and(y<=0Xf)', {}, [('x', '>=', -16), ('y', '<=', 15)], id='negative-hex-and'),
    pytest.param('(1>=x)and(0<=y)', {}, [('x', '<=', 1), ('y', '>=', 0)], id='reversed-atoms'),
    pytest.param('ctx.and.size>=0 and(ctx.and.size<10)', {}, [('ctx.and.size', '>=', 0), ('ctx.and.size', '<', 10)], id='qualified-word-components'),
    pytest.param('x<=LIMIT and(y>=0)', {'LIMIT': '1'}, [('x', '<=', 1), ('y', '>=', 0)], id='normal-json-bound'),
    pytest.param('limits.MAX>obj.and.size', {'limits.MAX': '0X10'}, [('obj.and.size', '<', 16)], id='qualified-json-reversed'),
    pytest.param('x>=MIN', {'MIN': '-0x10'}, [('x', '>=', -16)], id='json-negative-bound'),
    pytest.param('x<=1suffix(y>=0)', {}, None, id='ordinary-decimal-suffix'),
    pytest.param('x<=1anderson(y>=0)', {}, None, id='and-prefix-identifier'),
    pytest.param('x<10U', {}, None, id='unsigned-suffix'),
    pytest.param('x<1e3', {}, None, id='decimal-exponent'),
    pytest.param('x<10.5', {}, None, id='float'),
    pytest.param('x<0x10suffix', {}, None, id='hex-suffix'),
    pytest.param('x==010', {}, None, id='leading-zero'),
    pytest.param('x<1+2', {}, None, id='arithmetic'),
    pytest.param('x<1 and', {}, None, id='incomplete-tail'),
    pytest.param('x<1 and(y>=0', {}, None, id='missing-close'),
    pytest.param('', {}, None, id='empty'),
    pytest.param('1and(y>=0)>=x', {}, None, id='reversed-malformed-prefix'),
    pytest.param('x<LIMIT', {'LIMIT': '1and(y>=0)'}, None, id='json-value-code'),
    pytest.param('x<LIMIT', {'LIMIT': '10U'}, None, id='json-value-suffix'),
    pytest.param('x<LIMIT', {'LIMIT': 10}, None, id='json-number-value'),
    pytest.param('x<LIMIT trailing', {'LIMIT': '10'}, None, id='json-followed-by-junk'),
])
def test_original_conjunction_and_public_extraction_contract(text, constants, expected):
    constants = json.loads(json.dumps(constants))
    guard = GuardCondition(text=text, category="bounds", polarity="required", line=1,
                           concrete_values=constants)
    extracted = condition_smt._extract_bounds_constraints(guard)
    constrained = condition_smt._constraints_for_guard(guard)
    if expected is None:
        assert extracted == []
        assert constrained is None
    else:
        assert [(a.variable, a.operator, a.bound_value) for a in extracted] == expected
        assert constrained is not None
        assert [(a.variable, a.operator, a.bound_value) for a in constrained] == expected
    assert integer_conjunction(text, constants) == expected


@pytest.mark.parametrize("text", [
    pytest.param("x" * 8193, id="character-budget"),
    pytest.param("(" * 65 + "x<1" + ")" * 65, id="nesting-budget"),
    pytest.param(" && ".join(["x<1"] * 200), id="token-budget"),
])
def test_existing_budgets_decline_without_partial_atoms(text):
    guard = GuardCondition(text=text, category="bounds", polarity="required", line=1)
    assert condition_smt._extract_bounds_constraints(guard) == []
    assert condition_smt._constraints_for_guard(guard) is None
    assert integer_conjunction(text) is None
