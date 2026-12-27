"""Simple audit identifiers must consume the complete supplied string."""

import pytest

from core.audit._util import _is_valid_identifier


@pytest.mark.parametrize("name", ["a", "A0", "_", "_private", "parse_header"])
def test_valid_identifier_rejects_an_appended_terminal_lf(name):
    assert _is_valid_identifier(name) is True
    assert _is_valid_identifier(name + "\n") is False


@pytest.mark.parametrize("name", [
    "", "3bad", "a.b", "a::b", "a b", "a-b", "a;b", "é", "fooé",
    "a\nb", "a\r\n", "a\n\n", "\na", "a\r", "a\0", "a\t",
])
def test_other_non_identifiers_remain_rejected(name):
    assert _is_valid_identifier(name) is False
