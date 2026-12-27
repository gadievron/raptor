"""Storage spelling whitespace, independent of plain-char signedness.

These are helper API observations under supplied layouts, not source-consumer
precision, ABI inference, or source-level safety claims.
"""
import pytest
from core.smt_solver.integer_types import integer_type
from core.smt_solver.sizeof_model import builtin_integer_sizeof


WIDE_BYTE = {
    "name": "wide-byte-int32", "char_bits": 16, "short_bits": 16,
    "int_bits": 32, "long_bits": 64, "long_long_bits": 64,
    "representation": "twos-complement-no-padding", "source": "explicit",
}


@pytest.mark.parametrize("spelling, abi", [
    pytest.param("char", "lp64", id="plain-char-lp64"),
    pytest.param(" char ", "lp64", id="space-char-lp64"),
    pytest.param("\tchar\n", "lp64", id="tab-newline-char-lp64"),
    pytest.param("char", WIDE_BYTE, id="plain-char-wide-byte"),
    pytest.param(" char ", WIDE_BYTE, id="space-char-wide-byte"),
    pytest.param("\tchar\n", WIDE_BYTE, id="tab-newline-char-wide-byte"),
])
def test_plain_char_storage_ignores_surrounding_whitespace(spelling, abi):
    assert builtin_integer_sizeof(spelling, abi) == 1


@pytest.mark.parametrize("spelling, abi, expected", [
    pytest.param(" signed char ", "lp64", 1, id="signed-char-lp64"),
    pytest.param(" int ", "lp64", 4, id="int-lp64"),
    pytest.param(" signed char ", WIDE_BYTE, 1, id="signed-char-wide-byte"),
    pytest.param(" int ", WIDE_BYTE, 2, id="int-wide-byte"),
])
def test_other_builtin_storage_controls(spelling, abi, expected):
    assert builtin_integer_sizeof(spelling, abi) == expected


@pytest.mark.parametrize("spelling", [
    pytest.param("char char", id="duplicate-char"),
    pytest.param("char*", id="pointer-storage-is-unknown"),
    pytest.param("Char", id="case-sensitive-unsupported-name"),
])
def test_invalid_or_unmodeled_storage_stays_unresolved(spelling):
    assert builtin_integer_sizeof(spelling, "lp64") is None


def test_unknown_layout_stays_unresolved():
    assert builtin_integer_sizeof(" char ", "unknown") is None


@pytest.mark.parametrize("abi", [
    pytest.param("lp64", id="lp64"),
    pytest.param(WIDE_BYTE, id="wide-byte"),
])
def test_plain_char_signedness_remains_unresolved(abi):
    assert integer_type("char", abi) is None
    assert integer_type(" char ", abi) is None
