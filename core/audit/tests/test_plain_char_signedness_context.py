"""Plain char cannot supply target-independent signedness evidence."""

import pytest

from core.audit.condition_smt import declared_signedness
from core.audit.guard_predicate import (
    KIND_SIGNEDNESS_MIX,
    detect_guard_predicate_deviations,
)
from core.testing import requires_ts


@pytest.mark.parametrize("spelling, expected", [
    ("char", None),
    ("signed char", False),
    ("signed\tchar", False),
    ("signed\n char", False),
    ("unsigned char", True),
    ("unsigned\tchar", True),
    ("int", False),
    ("short", False),
    ("long", False),
    ("long long", False),
    ("unsigned int", True),
    ("size_t", True),
    ("u32", True),
    ("s64", False),
    ("uint8_t", True),
    ("int8_t", False),
    ("klen_t", None),
])
def test_declared_signedness_requires_context_for_plain_char(spelling, expected):
    assert declared_signedness("count", f"{spelling} count;") is expected


def _loop(name, spelling):
    return (
        f"int {name}(int *a, {spelling} n)\n"
        "{\n"
        f"    {spelling} i = 0;\n"
        "    int total = 0;\n"
        "    for (i = 0; i < n; i++)\n"
        "        total += a[i];\n"
        "    return total;\n"
        "}\n"
    )


def _census(spellings):
    source = "".join(_loop(f"sum_{letter}", spelling)
                     for letter, spelling in zip("abcd", spellings))
    deviations, stats = detect_guard_predicate_deviations(
        {"peers.c": source}, seed=b"plain-char-signedness",
    )
    # A quiet answer must come from an exercised census, not failed parsing.
    assert stats["sites"] == 4
    assert stats["groups"] == 1
    assert stats["predicate_ops"] >= 16
    assert stats["caps_hit"] is False
    assert len(stats["voted_sites"]) == 4
    assert stats["group_skips"] == {}
    assert stats["excluded_sites"] == {}
    return deviations


@requires_ts("c")
def test_plain_char_peer_does_not_establish_signedness_deviation():
    assert _census(["unsigned char"] * 3 + ["char"]) == []


@requires_ts("c")
@pytest.mark.parametrize("deviant_type", ["signed char", "int"])
def test_explicit_signed_peer_preserves_signedness_deviation(deviant_type):
    deviations = _census(["unsigned char"] * 3 + [deviant_type])
    assert len(deviations) == 1
    deviation = deviations[0]
    assert deviation.kind == KIND_SIGNEDNESS_MIX
    assert deviation.enclosing_function == "sum_d"
    assert deviation.majority_repr == "unsigned i < n"
    assert deviation.deviant_repr == "signed i < n"
    assert deviation.cwe == "CWE-195"
    assert deviation.n == 4
    assert deviation.conforming == 3


@requires_ts("c")
@pytest.mark.parametrize("spelling", ["char", "unsigned char", "signed char", "int", "klen_t"])
def test_uniform_or_unresolved_peers_do_not_establish_signedness_deviation(spelling):
    assert _census([spelling] * 4) == []
