"""Storage facts must not depend on whitespace around a builtin type."""

import pytest

from core.smt_solver.integer_abi import INTEGER_ABIS
from core.smt_solver.integer_types import integer_type
from core.smt_solver.sizeof_model import builtin_integer_sizeof


@pytest.mark.parametrize("spelling", ["char", " char ", "\tchar\n", "\r\nchar\t"])
@pytest.mark.parametrize("abi", ["lp64", "i16", "llp64"])
def test_plain_char_storage_does_not_require_signedness(spelling, abi):
    assert builtin_integer_sizeof(spelling, abi) == 1
    assert integer_type(spelling, abi) is None


def test_char_storage_is_one_target_byte_even_for_wide_bytes():
    abi = dict(INTEGER_ABIS["lp64"].record(), name="wide-byte", char_bits=16)
    assert builtin_integer_sizeof(" char ", abi) == 1
    assert builtin_integer_sizeof(" signed char ", abi) == 1
    assert builtin_integer_sizeof(" unsigned char ", abi) == 1
    assert builtin_integer_sizeof(" long ", abi) == 4


@pytest.mark.parametrize("spelling", [
    "char char", "char int", "char*", "char[4]", "Character",
    "const char", "unsigned signed char", "bool", "_Bool", "",
])
def test_spacing_fix_does_not_infer_unsupported_storage(spelling):
    assert builtin_integer_sizeof(spelling, "lp64") is None


def test_char_storage_still_requires_a_target_abi():
    assert builtin_integer_sizeof(" char ", None) is None
    assert builtin_integer_sizeof(" char ", "unknown") is None


def test_char_spacing_uses_stored_text_not_overridable_split():
    class Spelling(str):
        def split(self, *args, **kwargs):
            raise AssertionError("custom tokenization must not select storage")

    assert builtin_integer_sizeof(Spelling(" char "), "lp64") == 1
    assert builtin_integer_sizeof(Spelling(" char* "), "lp64") is None
