"""Conflicting recognized declarations cannot bind a location-free lookup."""

import pytest

from core.audit.condition_smt import declared_signedness
from core.audit.guard_predicate import (
    KIND_OFF_BY_ONE,
    KIND_OPERATOR_MISMATCH,
    KIND_SIGNEDNESS_MIX,
    REASON_TYPE_CONTEXT_DIFFERS,
    detect_guard_predicate_deviations,
)
from core.testing import requires_ts


@pytest.mark.parametrize("first,second", [("int", "unsigned int"), ("unsigned int", "int")])
def test_conflicting_recognized_sibling_declarations_are_unknown(first, second):
    source = f"void example(void) {{ {{ {first} i = 0; }} {{ {second} i = 0; }} }}"
    assert declared_signedness("i", source) is None


@pytest.mark.parametrize("first,second,expected", [
    ("int", "int", False),
    ("signed char", "int", False),
    ("unsigned char", "unsigned char", True),
    ("unsigned int", "unsigned char", True),
])
def test_consistent_recognized_declarations_preserve_sign(first, second, expected):
    source = f"void example(void) {{ {{ {first} i; }} {{ {second} i; }} }}"
    assert declared_signedness("i", source) is expected


@pytest.mark.parametrize("known", ["int", "unsigned char"])
@pytest.mark.parametrize("plain_first", [False, True])
def test_plain_char_prevents_definite_sign_among_recognized_declarations(known, plain_first):
    spellings = ["char", known] if plain_first else [known, "char"]
    source = "void example(void) { " + " ".join(f"{{ {kind} i; }}" for kind in spellings) + " }"
    assert declared_signedness("i", source) is None


@pytest.mark.parametrize("actual,fake,expected", [("int", "unsigned char", False), ("unsigned char", "int", True)])
@pytest.mark.parametrize("noncode", ["/* {fake} i */", 'const char *note = "{fake} i";'])
def test_noncode_does_not_add_conflicting_declarations(actual, fake, expected, noncode):
    source = noncode.format(fake=fake) + f"\n{actual} i;\n" + noncode.format(fake=fake)
    assert declared_signedness("i", source) is expected


def _loop(name, actual, earlier=None, relop="<"):
    earlier_block = "" if earlier is None else f"    {{ {earlier} i = 0; (void)i; }}\n"
    return (
        f"int {name}(int *a, int n)\n"
        "{\n" + earlier_block +
        "    {\n"
        f"        {actual} i = 0;\n"
        "        int total = 0;\n"
        f"        for (i = 0; i {relop} n; i++)\n"
        "            total += a[i];\n"
        "        return total;\n"
        "    }\n"
        "}\n"
    )


def _census(actual, earlier=None, relop="<", with_stats=False):
    source = "".join(_loop(f"sum_{letter}", "unsigned int") for letter in "abc")
    source += _loop("sum_d", actual, earlier, relop)
    deviations, stats = detect_guard_predicate_deviations(
        {"peers.c": source}, seed=b"declaration-sign-conflicts",
    )
    assert stats["sites"] == 4
    assert stats["groups"] == 1
    assert stats["predicate_ops"] >= 16
    assert stats["caps_hit"] is False
    # These assert census execution, not eligibility in the signedness subvote.
    assert len(stats["voted_sites"]) == 4
    assert stats["group_skips"] == {}
    assert stats["excluded_sites"] == {}
    return (deviations, stats) if with_stats else deviations


@requires_ts("c")
def test_reverse_conflict_is_unknown_without_resolving_the_actual_iterator():
    source = _loop("sum_d", "int", earlier="unsigned int")
    assert declared_signedness("i", source) is None
    # A location-free refusal does not recover the later signed iterator.
    assert _census("int", earlier="unsigned int") == []


@requires_ts("c")
@pytest.mark.parametrize("earlier", [None, "unsigned char", "unsigned int"])
def test_uniform_unsigned_nested_loop_controls_remain_quiet(earlier):
    assert _census("unsigned int", earlier=earlier) == []


@requires_ts("c")
@pytest.mark.parametrize("earlier", [None, "int", "signed char"])
def test_consistent_signed_declarations_preserve_positive_control(earlier):
    deviations = _census("int", earlier=earlier)
    assert len(deviations) == 1
    deviation = deviations[0]
    assert deviation.kind == KIND_SIGNEDNESS_MIX
    assert deviation.enclosing_function == "sum_d"
    assert deviation.majority_repr == "unsigned i < n"
    assert deviation.deviant_repr == "signed i < n"
    assert deviation.cwe == "CWE-195"
    assert (deviation.n, deviation.conforming) == (4, 3)


@requires_ts("c")
def test_conflicting_signs_with_uniform_operators_do_not_establish_either_drift():
    deviations, stats = _census("unsigned int", earlier="int", with_stats=True)
    assert deviations == []
    assert not stats["inconclusive_reasons"].get(REASON_TYPE_CONTEXT_DIFFERS)


@requires_ts("c")
def test_unknown_conflicting_sign_with_minority_operator_allows_syntactic_vote():
    deviations, stats = _census("unsigned int", earlier="int", relop="<=", with_stats=True)
    # Declassification withdraws the former type-based suppression; it does
    # not merely remove findings. The operator vote has its own premises.
    assert [deviation.kind for deviation in deviations] == [KIND_OFF_BY_ONE]
    assert deviations[0].enclosing_function == "sum_d"
    assert deviations[0].majority_repr == "i < n"
    assert deviations[0].deviant_repr == "i <= n"
    assert all(deviation.kind != KIND_SIGNEDNESS_MIX for deviation in deviations)
    assert not stats["inconclusive_reasons"].get(REASON_TYPE_CONTEXT_DIFFERS)


@requires_ts("c")
def test_unambiguous_opposite_sign_keeps_type_based_operator_suppression():
    deviations, stats = _census("int", relop="<=", with_stats=True)
    assert all(deviation.kind not in {KIND_OFF_BY_ONE, KIND_OPERATOR_MISMATCH}
               for deviation in deviations)
    # Suppression is scoped to the operator vote: signedness drift remains.
    assert [deviation.kind for deviation in deviations] == [KIND_SIGNEDNESS_MIX]
    assert stats["inconclusive_reasons"].get(REASON_TYPE_CONTEXT_DIFFERS) == 1


@requires_ts("c")
@pytest.mark.parametrize("earlier", ["unsigned int", "unsigned char"])
def test_consistent_recognized_signs_preserve_operator_vote(earlier):
    deviations, stats = _census("unsigned int", earlier=earlier, relop="<=", with_stats=True)
    assert [deviation.kind for deviation in deviations] == [KIND_OFF_BY_ONE]
    assert deviations[0].enclosing_function == "sum_d"
    assert not stats["inconclusive_reasons"].get(REASON_TYPE_CONTEXT_DIFFERS)
