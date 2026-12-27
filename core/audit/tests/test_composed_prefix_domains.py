"""Proposed source-based coverage for composed prefix interval arithmetic."""

import pytest

from core.audit.arithmetic_prefix import PrefixIntegerModel
from core.audit.condition_extraction import _get_parser
from core.audit.integer_abi import resolve_integer_abi


@pytest.fixture(autouse=True)
def dependencies_and_semantic_budget(monkeypatch):
    pytest.importorskip("z3")
    pytest.importorskip("tree_sitter_c")
    from core.audit import arithmetic_prefix_obligations

    # Match the existing semantic tests: deadline behavior has separate tests.
    monkeypatch.setattr(arithmetic_prefix_obligations, "_BUDGET_MS", 5000)


def source_model(spelling, numerator, divisor, operator, abi):
    data = (
        f"long Read({spelling} Numerator, {spelling} Denominator)"
        f"{{return ({numerator}) {operator} ({divisor});}}"
    ).encode()
    root = _get_parser("c").parse(data).root_node
    assert not root.has_error
    body = root.named_children[0].child_by_field_name("body")
    statement = body.named_children[0]
    assert statement.type == "return_statement"
    expression = statement.named_children[0]
    assert expression.type == "binary_expression"
    assert data[expression.child_by_field_name("operator").start_byte:
                expression.child_by_field_name("operator").end_byte].decode() == operator
    return PrefixIntegerModel(data, "c", resolve_integer_abi(abi)), expression


def quotient_toward_zero(numerator, divisor):
    magnitude = abs(numerator) // abs(divisor)
    return -magnitude if (numerator < 0) != (divisor < 0) else magnitude


@pytest.mark.parametrize("operator", ["/", "%"])
@pytest.mark.parametrize("abi", ["lp64", "i16"])
@pytest.mark.parametrize("spelling,negative_numerator,negative_divisor", [
    ("signed char", True, False),
    ("signed char", True, True),
    ("unsigned short", False, False),
    ("long", True, False),
    ("long", True, True),
])
def test_composed_nonsingleton_domains_contain_all_reachable_results(
    operator, abi, spelling, negative_numerator, negative_divisor,
):
    numerator = "(Numerator & 15) - 8" if negative_numerator else "Numerator & 15"
    divisor = "-((Denominator & 3) + 1)" if negative_divisor else "(Denominator & 3) + 1"
    model, expression = source_model(spelling, numerator, divisor, operator, abi)
    # These are explicit declared-layout expectations, not a second type engine.
    width = {"signed char": {"lp64": 32, "i16": 16},
             "unsigned short": {"lp64": 32, "i16": 16},
             "long": {"lp64": 64, "i16": 32}}[spelling][abi]
    signed = not (spelling == "unsigned short" and abi == "i16")
    kind = model.expression_kind(expression)
    assert kind is not None and (kind.width, kind.signed) == (width, signed)
    numerator_domain = model.value_domain(expression.child_by_field_name("left"))
    divisor_domain = model.value_domain(expression.child_by_field_name("right"))
    assert numerator_domain is not None and numerator_domain[0] < numerator_domain[1]
    assert divisor_domain is not None and divisor_domain[0] < divisor_domain[1]
    assert divisor_domain[1] < 0 or divisor_domain[0] > 0
    domain = model.value_domain(expression)
    assert domain is not None

    # All low four/two-bit patterns occur in each declared parameter type.
    # Thus these sets enumerate every reachable composed operand value;
    # parameters are independent, so their Cartesian product is attainable.
    numerators = range(-8, 8) if negative_numerator else range(16)
    divisors = range(-4, 0) if negative_divisor else range(1, 5)
    expected_results = set()
    for a in numerators:
        for b in divisors:
            quotient = quotient_toward_zero(a, b)
            result = quotient if operator == "/" else a - b * quotient
            expected_results.add(result)
            assert domain[0] <= result <= domain[1], (abi, spelling, operator, a, b, domain)
    if negative_numerator:
        # Ensure the finite oracle exercises truncation and signed remainders.
        assert quotient_toward_zero(-7, 3) == -2
        assert -7 - 3 * quotient_toward_zero(-7, 3) == -1
        assert min(expected_results) < 0 < max(expected_results)


@pytest.mark.parametrize("operator", ["/", "%"])
@pytest.mark.parametrize("abi", ["lp64", "i16"])
@pytest.mark.parametrize("spelling", ["signed char", "unsigned short", "long"])
def test_composed_divisor_that_can_be_zero_refuses_domain(operator, abi, spelling):
    model, expression = source_model(
        spelling, "Numerator & 15", "Denominator & 3", operator, abi,
    )
    divisor_domain = model.value_domain(expression.child_by_field_name("right"))
    assert divisor_domain is not None and divisor_domain[0] <= 0 <= divisor_domain[1]
    # Denominator=0 is a reachable source input, not only an interval artifact.
    assert model.value_domain(expression) is None
