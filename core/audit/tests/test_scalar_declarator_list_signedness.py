"""Finite standalone scalar builtin declaration-list signedness leads."""
import pytest
from core.audit.condition_smt import declared_signedness
from core.audit.guard_predicate import detect_guard_predicate_deviations, KIND_SIGNEDNESS_MIX


@pytest.mark.parametrize("source,expected", [
    ("unsigned int first, count;", True), ("signed int first, count;", False),
    ("unsigned long const int first=0, count=1;", True),
    ("volatile signed short int first=-1, count=+2;", False),
    ("int first, middle=0, count=-3;", False),
    ("void f(void){unsigned int first=0, count=0;}", True),
    ("unsigned int prior; unsigned int first, count;", True),
    ("unsigned int first,count; signed int count;", None),
    ("unsigned int first,count; unsigned long count;", True),
    ("char first,count;", None), ("unsigned char first,count;", True),
    ("signed char first,count;", False),
    ("/* signed int first,count; */ unsigned int first,count;", True),
    ('const char *text="int first,count;"; unsigned first,count;', True),
    ("unsigned first,count; /* unfinished", None),
])
def test_original_helper_complete_scalar_lists(source, expected):
    assert declared_signedness("count", source) is expected


@pytest.mark.parametrize("source", [
    "unsigned int first,count", "unsigned int first,count,;",
    "unsigned int first,count,first;", "unsigned int first,count_extra;",
    "unsigned int first,counted;", "unsigned int first,*count;",
    "unsigned int first,count[2];", "unsigned int first,count();",
    "unsigned int first,count=call();", "unsigned int first,count={0};",
    "unsigned int first,count=1+2;", "unsigned int first,count=0x10;",
    "unsigned int first,count=01;", "unsigned int first,count=1U;",
    "unsigned int first,count __attribute__((unused));",
    "typedef unsigned int first,count;", "for(unsigned int first=0,count=0;count<1;count++){}",
    "size_t first,count;", "unsigned signed int first,count;",
    "void f(unsigned int first,count);",
])
def test_unsupported_lists_supply_no_new_sign(source):
    # Textual admission/refusal controls, not source-program validity claims.
    assert declared_signedness("count", source) is None


@pytest.mark.parametrize("source,expected", [
    ("unsigned int count, *other;", True),
    ("unsigned int *count;", True),
    ("unsigned int count, broken=call();", True),
    ("size_t count;", True), ("const char count;", None),
])
def test_legacy_first_declarator_and_alias_behavior(source, expected):
    assert declared_signedness("count", source) is expected


def peer(name, declaration):
    return (f"int {name}(int *a,int n)\n{{\n    {declaration}\n"
            "    int total=0;\n    for(i=0;i<n;i++)\n"
            "        total+=a[i];\n    return total;\n}\n")


@pytest.mark.parametrize("fourth,expected_mix", [
    ("int first=0,i=0;", True), ("int i=0;", True),
    ("unsigned int first=0,i=0;", False), ("unsigned int i=0;", False),
])
def test_actual_public_peer_census_second_scalar(fourth, expected_mix):
    source=(peer("peer_a","unsigned int i=0;")+peer("peer_b","unsigned int i=0;")
            +peer("peer_c","unsigned int i=0;")+peer("peer_d",fourth))
    deviations,stats=detect_guard_predicate_deviations({"peers.c":source},seed=b"scalar-list")
    mixed=[d for d in deviations if d.kind==KIND_SIGNEDNESS_MIX]
    assert len(mixed)==int(expected_mix),deviations
    if expected_mix:
        assert mixed[0].enclosing_function=="peer_d"
        assert mixed[0].n==4 and mixed[0].conforming==3
    assert stats["sites"]==4 and stats["groups"]==1,stats
    assert stats["caps_hit"] is False and stats["inconclusive_reasons"]=={},stats


@pytest.mark.parametrize("source,expected", [
    pytest.param('unsigned int v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,count;', True, id='sixteen-supported'),
    pytest.param('unsigned int v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15,count;', None, id='seventeen-refused'),
    pytest.param('unsigned int first,                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                count;', None, id='semicolon-beyond-scan'),
    pytest.param('unsigned int *first,count;', None, id='pointer-sibling'),
    pytest.param('unsigned int first[2],count;', None, id='array-sibling'),
    pytest.param('unsigned\tlong int\n first = -1,\n count = +2; ', True, id='multiline-scalar'),
    pytest.param('consume unsigned int first,count;', None, id='nonstatement-prefix'),
])
def test_finite_scalar_list_admission_boundaries(source, expected):
    """Finite text-model boundaries, not malformed-source validity claims."""
    assert declared_signedness("count", source) is expected
