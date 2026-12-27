"""Complete builtin declaration spellings preserve conservative sign votes."""
import pytest
from core.audit.condition_smt import declared_signedness
from core.audit.guard_predicate import detect_guard_predicate_deviations, KIND_SIGNEDNESS_MIX


@pytest.mark.parametrize("spelling,expected", [
    ("unsigned long int", True), ("unsigned short int", True),
    ("unsigned long long int", True), ("long unsigned int", True),
    ("long int unsigned", True), ("int unsigned long", True),
    ("short unsigned int", True), ("int short unsigned", True),
    ("long unsigned long int", True), ("unsigned", True),
    ("unsigned int", True), ("unsigned long", True),
    ("unsigned short", True), ("unsigned char", True),
    ("signed long int", False), ("long signed int", False),
    ("long int signed", False), ("signed short int", False),
    ("short signed", False), ("int long long signed", False),
    ("signed", False), ("signed int", False), ("signed char", False),
    ("int", False), ("long", False), ("long long", False), ("short", False),
    ("size_t", True), ("uint32_t", True), ("__u64", True),
    ("ssize_t", False), ("int16_t", False), ("__s32", False),
    ("unsigned\tlong\nint", True),
])
def test_original_declared_signedness_complete_spelling(spelling, expected):
    assert declared_signedness("count", spelling + " count;") is expected


@pytest.mark.parametrize("spelling", [
    "unsigned signed int", "unsigned unsigned int", "int int",
    "long long long int", "short long int", "unsigned char int",
    "char long", "signed signed char", "short short", "char", "unknown_t",
    "unsigned float int", "double unsigned int", "_Bool unsigned int",
])
def test_malformed_plainchar_and_unknown_refuse(spelling):
    assert declared_signedness("count", spelling + " count;") is None


@pytest.mark.parametrize("source,expected", [
    ("unsigned long int count; unsigned int count;", True),
    ("unsigned long int count; signed int count;", None),
    ("signed short int count; int count;", False),
    ("unsigned int count; char count;", None),
    ("/* signed int count; */ unsigned long int count;", True),
    ('const char *text="signed int count;"; unsigned short int count;', True),
    ('unsigned int count; /* unfinished', None),
    ('unsigned int count; "unfinished', None),
    ("unsigned long int *count;", True),
    ("signed short int ** count;", False),
    ("unsigned long int unrelated;", None),
])
def test_prior_conservative_and_legacy_star_contracts(source, expected):
    assert declared_signedness("count", source) is expected


def peer(name, spelling):
    return (f"int {name}(int *a, {spelling} n)\n{{\n"
            f"    {spelling} count = 0;\n"
            "    int total = 0;\n"
            "    for (count = 0; count < n; count++)\n"
            "        total += a[count];\n"
            "    return total;\n}\n")


@pytest.mark.parametrize("fourth,expected_mix", [
    ("unsigned long int", False), ("unsigned short int", False),
    ("long unsigned int", False), ("signed int", True),
])
def test_actual_public_peer_census(fourth, expected_mix):
    source = (peer("peer_a", "unsigned int") + peer("peer_b", "unsigned int")
              + peer("peer_c", "unsigned int") + peer("peer_d", fourth))
    deviations, stats = detect_guard_predicate_deviations({"peers.c": source}, seed=b"builtin-spelling")
    mixed = [d for d in deviations if d.kind == KIND_SIGNEDNESS_MIX]
    assert len(mixed) == int(expected_mix), deviations
    if expected_mix:
        assert mixed[0].enclosing_function == "peer_d"
        assert mixed[0].n == 4 and mixed[0].conforming == 3
    assert stats["sites"] == 4 and stats["groups"] == 1, stats
    assert stats["caps_hit"] is False, stats
    assert stats["inconclusive_reasons"] == {}, stats
