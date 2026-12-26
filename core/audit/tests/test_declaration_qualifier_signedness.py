"""Finite const/volatile placement in known builtin signedness spellings.

Const fixtures are declaration lookups only. Public census fixtures increment
mutable volatile counters; no const counter is ever incremented. This does not
claim a complete declaration/type/scope parser or source arithmetic proof.
"""
import pytest
from core.audit.condition_smt import declared_signedness
from core.audit.guard_predicate import detect_guard_predicate_deviations, KIND_SIGNEDNESS_MIX


@pytest.mark.parametrize("spelling,expected", [
    ("unsigned long const int", True), ("unsigned volatile short int", True),
    ("unsigned volatile long int", True), ("const unsigned long int", True),
    ("volatile unsigned short int", True), ("unsigned long int const", True),
    ("unsigned short int volatile", True), ("long const unsigned int", True),
    ("int volatile long unsigned", True), ("unsigned const long volatile long int", True),
    ("const volatile unsigned", True), ("unsigned volatile char", True),
    ("signed long const int", False), ("signed volatile short int", False),
    ("const signed long int", False), ("long int volatile signed", False),
    ("volatile signed char", False), ("int const", False),
    ("short volatile", False), ("const long long", False),
    ("unsigned\tvolatile\nlong int", True),
    ("const size_t", True), ("volatile uint32_t", True),
    ("const ssize_t", False), ("volatile int32_t", False),
])
def test_original_qualified_builtin_declaration(spelling, expected):
    assert declared_signedness("count", spelling + " count;") is expected


@pytest.mark.parametrize("spelling", [
    "const", "volatile", "const volatile", "volatile const volatile",
    "unsigned const signed int", "unsigned volatile unsigned int",
    "long const short int", "long volatile long long int", "int const int",
    "unsigned const char int", "const unsigned float int",
    "volatile double unsigned int", "const _Bool unsigned int",
    "const char", "char volatile", "unknown_t const", "const unknown_t",
])
def test_qualifier_only_malformed_plainchar_and_unsupported_unknown(spelling):
    assert declared_signedness("count", spelling + " count;") is None


@pytest.mark.parametrize("source,expected", [
    ("unsigned const long int count; unsigned int count;", True),
    ("unsigned volatile long int count; signed int count;", None),
    ("signed const short int count; int count;", False),
    ("unsigned volatile int count; const char count;", None),
    ("/* signed int count; */ unsigned const long int count;", True),
    ('const char *text="signed int count;"; unsigned volatile short int count;', True),
    ("unsigned int count; /* unfinished", None),
    ('unsigned int count; "unfinished', None),
    ("unsigned long const int *count;", True),
    ("signed volatile short int ** count;", False),
    ("volatile size_t count;", True),
    ("size_t const count;", None),
    ("unsigned const int unrelated;", None),
])
def test_prior_conservative_contracts(source, expected):
    assert declared_signedness("count", source) is expected


def peer(name, spelling):
    return (f"int {name}(int *a, unsigned int n)\n{{\n"
            f"    {spelling} count = 0;\n"
            "    int total = 0;\n"
            "    for (count = 0; count < n; count++)\n"
            "        total += a[count];\n"
            "    return total;\n}\n")


@pytest.mark.parametrize("fourth,expected_mix", [
    ("unsigned volatile long int", False),
    ("unsigned volatile short int", False),
    ("volatile unsigned long int", False),
    ("signed volatile long int", True),
])
def test_actual_public_census_mutable_volatile_counter(fourth, expected_mix):
    source = (peer("peer_a", "unsigned int") + peer("peer_b", "unsigned int")
              + peer("peer_c", "unsigned int") + peer("peer_d", fourth))
    deviations, stats = detect_guard_predicate_deviations({"peers.c": source}, seed=b"qualifier-spelling")
    mixed = [d for d in deviations if d.kind == KIND_SIGNEDNESS_MIX]
    assert len(mixed) == int(expected_mix), deviations
    if expected_mix:
        assert mixed[0].enclosing_function == "peer_d"
        assert mixed[0].n == 4 and mixed[0].conforming == 3
    assert stats["sites"] == 4 and stats["groups"] == 1, stats
    assert stats["caps_hit"] is False, stats
    assert stats["inconclusive_reasons"] == {}, stats
