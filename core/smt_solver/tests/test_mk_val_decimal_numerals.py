"""Wide integer bit patterns use decimal encoding without host setting changes."""

import pytest

from core.smt_solver import mk_val


_WIDTH = 20000
_MODULUS = 1 << _WIDTH
_MAGNITUDE = 10**5000 + 37


@pytest.mark.parametrize(
    "value,expected",
    [
        (_MAGNITUDE, _MAGNITUDE),
        (-_MAGNITUDE, _MODULUS - _MAGNITUDE),
        (_MAGNITUDE + _MODULUS, _MAGNITUDE),
        (-_MAGNITUDE - _MODULUS, _MODULUS - _MAGNITUDE),
    ],
    ids=[
        "positive-in-width",
        "negative-in-width",
        "positive-large-remainder",
        "negative-large-remainder",
    ],
)
def test_wide_integer_decimal_numeral_preserves_bits(value, expected):
    result = mk_val(value, _WIDTH)
    assert result.size() == _WIDTH
    assert result.as_binary_string() == format(expected, "b")
