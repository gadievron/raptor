"""Public scalar-site controls for effectful and pure assignment RHS forms."""

import pytest

from core.audit.invariant_smt import check_site_preservation

pytestmark = pytest.mark.usefixtures("invariant_unit_worker")
z3 = pytest.importorskip("z3")


@pytest.mark.parametrize("code", [
    pytest.param("x += --y;", id="compound-predecrement"),
    pytest.param("x = x + --y;", id="assignment-predecrement"),
])
def test_rhs_update_requires_explicit_source_refusal(code):
    result = check_site_preservation(
        "x >= 0", code, pre_conditions=("x == 0", "y == 0"),
    )
    assert result.verdict == "out_of_scope"
    assert result.reason


@pytest.mark.parametrize("code", [
    pytest.param("x += - -y;", id="compound-spaced-negation"),
    pytest.param("x = x + - -y;", id="assignment-spaced-negation"),
])
def test_spaced_unary_negation_remains_pure(code):
    result = check_site_preservation(
        "x >= 0", code, pre_conditions=("x == 0", "y == 1"),
    )
    assert result.verdict == "preserved"


@pytest.mark.parametrize("code", [
    pytest.param("x += y;", id="compound-pure-addition"),
    pytest.param("x = x + y;", id="assignment-pure-addition"),
    pytest.param("x += -y;", id="compound-pure-negation"),
])
def test_ordinary_pure_rhs_remains_admitted(code):
    result = check_site_preservation(
        "x >= 0", code, pre_conditions=("x == 0", "y == 0"),
    )
    assert result.verdict == "preserved"


@pytest.mark.parametrize("code", [
    pytest.param("x++;", id="standalone-increment"),
    pytest.param("x--;", id="standalone-decrement"),
])
def test_standalone_scalar_updates_remain_admitted(code):
    result = check_site_preservation(
        "x >= 0", code, pre_conditions=("x == 1",),
    )
    assert result.verdict == "preserved"
