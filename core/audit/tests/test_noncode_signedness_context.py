"""Noncode declaration spellings must not control signedness evidence."""

import pytest

from core.audit.condition_smt import declared_signedness
from core.audit.guard_predicate import KIND_SIGNEDNESS_MIX, detect_guard_predicate_deviations
from core.testing import requires_ts


@pytest.mark.parametrize("noncode", [
    "/* {fake} i */",
    "// {fake} i\n",
    'const char *note = "{fake} i";',
])
@pytest.mark.parametrize("actual,fake,expected", [
    ("unsigned char", "int", True),
    ("int", "unsigned char", False),
])
def test_noncode_before_real_declaration_does_not_supply_signedness(noncode, actual, fake, expected):
    source = "void example(void) {\n" + noncode.format(fake=fake) + f"\n{actual} i = 0;\n}}"
    assert declared_signedness("i", source) is expected


@pytest.mark.parametrize("fake", ["int", "unsigned char"])
@pytest.mark.parametrize("noncode", ["/* {fake} i */", 'const char *note = "{fake} i";'])
def test_noncode_without_real_declaration_remains_unknown(fake, noncode):
    assert declared_signedness("i", "void example(void) {\n" + noncode.format(fake=fake) + "\n}") is None


@pytest.mark.parametrize("actual,fake,expected", [
    ("unsigned char", "int", True),
    ("int", "unsigned char", False),
])
def test_real_declaration_before_literal_keeps_its_signedness(actual, fake, expected):
    source = f'{actual} i = 0;\nconst char *note = "{fake} i";'
    assert declared_signedness("i", source) is expected


@pytest.mark.parametrize("neighbor", ["ii", "i_count", "prefix_i"])
@pytest.mark.parametrize("actual,fake,expected", [
    ("unsigned char", "int", True),
    ("int", "unsigned char", False),
])
def test_other_identifiers_do_not_answer_for_tested_variable(neighbor, actual, fake, expected):
    assert declared_signedness("i", f"{fake} {neighbor};\n{actual} i;") is expected


def _loop(name, actual, prelude="", after=""):
    return (
        f"int {name}(int *a, int n)\n"
        "{\n"
        f"    {prelude}\n"
        f"    {actual} i = 0;\n"
        f"    {after}\n"
        "    int total = 0;\n"
        "    for (i = 0; i < n; i++)\n"
        "        total += a[i];\n"
        "    return total;\n"
        "}\n"
    )


def _census(actual, prelude="", after=""):
    source = "".join(_loop(f"sum_{letter}", "unsigned char") for letter in "abc")
    source += _loop("sum_d", actual, prelude, after)
    deviations, stats = detect_guard_predicate_deviations(
        {"peers.c": source}, seed=b"noncode-declaration",
    )
    assert stats["sites"] == 4
    assert stats["groups"] == 1
    assert stats["predicate_ops"] >= 16
    assert stats["caps_hit"] is False
    assert len(stats["voted_sites"]) == 4
    assert stats["group_skips"] == {}
    assert stats["excluded_sites"] == {}
    return deviations


def _assert_signed_deviant(deviations):
    assert len(deviations) == 1
    deviation = deviations[0]
    assert deviation.kind == KIND_SIGNEDNESS_MIX
    assert deviation.enclosing_function == "sum_d"
    assert deviation.majority_repr == "unsigned i < n"
    assert deviation.deviant_repr == "signed i < n"
    assert deviation.cwe == "CWE-195"
    assert (deviation.n, deviation.conforming) == (4, 3)


@requires_ts("c")
@pytest.mark.parametrize("noncode", ["/* int i */", "// int i", 'const char *note = "int i";'])
def test_noncode_cannot_create_false_signedness_deviation(noncode):
    assert _census("unsigned char", prelude=noncode) == []


@requires_ts("c")
@pytest.mark.parametrize("noncode", [
    "/* unsigned char i */", "// unsigned char i", 'const char *note = "unsigned char i";',
])
def test_noncode_cannot_hide_real_signedness_deviation(noncode):
    _assert_signed_deviant(_census("int", prelude=noncode))


@requires_ts("c")
@pytest.mark.parametrize("after", ["", 'const char *note = "unsigned char i";'])
def test_real_signed_declaration_preceding_literal_preserves_positive_control(after):
    _assert_signed_deviant(_census("int", after=after))


@requires_ts("c")
@pytest.mark.parametrize("after", ["", 'const char *note = "int i";'])
def test_uniform_unsigned_declarations_preceding_literal_preserve_negative_control(after):
    assert _census("unsigned char", after=after) == []


@pytest.mark.parametrize("literal", [
    'L"{fake} i"',
    'u8"{fake} i"',
    'R"tag({fake} i)tag"',
    'u8R"tag({fake} i)tag"',
])
@pytest.mark.parametrize("actual,fake,expected", [
    ("unsigned char", "int", True),
    ("int", "unsigned char", False),
])
def test_prefixed_and_raw_literals_do_not_supply_declarations(literal, actual, fake, expected):
    code = "const auto note = " + literal.format(fake=fake) + ";\n" + actual + " i;"
    assert declared_signedness("i", code) is expected


@pytest.mark.parametrize("tail", [
    "/* unfinished comment",
    'const char *note = "unfinished literal',
    "\\\nint other;",
    "??/\nint other;",
])
def test_unresolved_lexical_translation_cannot_supply_type_evidence(tail):
    assert declared_signedness("i", "unsigned char i;\n" + tail) is None
