"""Outgoing JSON stops at its existing byte limit without changing wire data."""

import sys

import pytest

from core.audit._json_protocol import encode


@pytest.mark.parametrize("container", ["array", "object"])
def test_oversized_prefix_stops_before_later_integer_conversion(container: str) -> None:
    digit_limit = sys.get_int_max_str_digits()
    assert digit_limit > 0
    later = 10 ** digit_limit
    value = ["x" * 64, later] if container == "array" else {"prefix": "x" * 64, "later": later}
    with pytest.raises(ValueError, match="JSON record exceeds byte budget"):
        encode(value, 16)


@pytest.mark.parametrize("value,expected", [
    (None, b"null"),
    ({"message": "é", "values": (1, True)}, b'{"message": "\\u00e9", "values": [1, true]}'),
])
def test_outbound_wire_bytes_and_exact_boundary(value: object, expected: bytes) -> None:
    assert encode(value, len(expected)) == expected
    with pytest.raises(ValueError, match="JSON record exceeds byte budget"):
        encode(value, len(expected) - 1)
