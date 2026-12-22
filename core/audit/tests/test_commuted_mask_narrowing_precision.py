"""Complete commuted mask initializers in the original numerical diagnostic.

Uses retained real JSON/SMT infrastructure, with fixture-substituted OS
confinement. This is diagnostic model coverage, not C execution or a proof.
Ordinary collection requires no task-specific environment variables.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import condition_smt, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def diagnostic_pins():
    values = tuple(os.environ.get(key) for key in (
        "SMT_DIAGNOSTIC_SOURCE_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256"))
    if all(value is None for value in values):
        return
    assert all(values), "diagnostic pins must be all absent or all supplied"
    for path, expected in zip((Path(condition_smt.__file__), Path(__file__)), values):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def code(rhs, parameter="int", destination="unsigned char", name="n", before="", tail="", prefix=""):
    return prefix + f"void Read({parameter} {name}) {{\n{before}  {destination} out={rhs};\n{tail}}}\n"


def query(source, language="c"):
    diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("language,rhs,mask,destination,maximum", [
    pytest.param("c", "255 & n", 255, "unsigned char", 255, id="C-left255"),
    pytest.param("c", "n & 255", 255, "unsigned char", 255, id="C-right255"),
    pytest.param("c", "0 & n", 0, "unsigned char", 255, id="C-left0"),
    pytest.param("c", "127 & n", 127, "unsigned char", 255, id="C-left127"),
    pytest.param("c", "255U & n", 255, "unsigned char", 255, id="C-left-U"),
    pytest.param("c", "255ULL & n", 255, "unsigned char", 255, id="C-left-ULL"),
    pytest.param("cpp", "255 & n", 255, "unsigned char", 255, id="CPP-left255"),
    pytest.param("cpp", "n & 255", 255, "unsigned char", 255, id="CPP-right255"),
    pytest.param("cpp", "255 bitand n", 255, "unsigned char", 255, id="CPP-word-left255"),
    pytest.param("cpp", "n bitand 255", 255, "unsigned char", 255, id="CPP-word-right255"),
    pytest.param("cpp", "0 bitand n", 0, "unsigned char", 255, id="CPP-word-left0"),
    pytest.param("cpp", "127 bitand n", 127, "unsigned char", 255, id="CPP-word-left127"),
    pytest.param("c", "127 & n", 127, "signed char", 127, id="C-signed-byte-fit"),
    pytest.param("c", "32767 & n", 32767, "unsigned short", 65535, id="C-existing-cap-fit"),
    pytest.param("cpp", "32767 bitand n", 32767, "unsigned short", 65535, id="CPP-existing-cap-fit"),
])
def test_complete_masks_fit_in_either_operand_order(language, rhs, mask, destination, maximum):
    # Clearing every bit absent from a nonnegative mask bounds the result by
    # that mask. Explicit integer examples are independent of the parser.
    assert 0 <= mask <= maximum
    assert (255 & 256, 256 & 255, -1 & 255) == (0, 0, 255)
    assert (127 & -1, 32767 & -1, 0 & -1) == (127, 32767, 0)
    assert query(code(rhs, destination=destination), language).narrowing_found is False


@pytest.mark.parametrize("language,rhs,destination,assigned,maximum", [
    pytest.param("c", "511 & n", "unsigned char", 256, 255, id="C-mask511"),
    pytest.param("c", "255 & n", "signed char", 255, 127, id="C-signed-byte-loss"),
    pytest.param("c", "n", "unsigned char", 256, 255, id="C-bare"),
    pytest.param("c", "(255 & n) + 256", "unsigned char", 256, 255, id="C-partial-expression"),
    pytest.param("cpp", "511 bitand n", "unsigned char", 256, 255, id="CPP-mask511"),
    pytest.param("cpp", "n & 511", "unsigned char", 256, 255, id="CPP-right-mask511"),
])
def test_real_losing_neighbors_remain_candidates(language, rhs, destination, assigned, maximum):
    assert (511 & 256, 255 & 255, (255 & 0) + 256) == (256, 255, 256)
    assert assigned > maximum
    assert query(code(rhs, destination=destination), language).narrowing_found is True


@pytest.mark.parametrize("language,rhs,destination", [
    pytest.param("c", "0xff & n", "unsigned char", id="C-hex-fit"),
    pytest.param("c", "32768 & n", "unsigned short", id="C-over-existing-cap"),
    pytest.param("cpp", "32768 bitand n", "unsigned short", id="CPP-over-existing-cap"),
])
def test_existing_literal_and_cap_noncoverage_is_not_expanded(language, rhs, destination):
    # This explicit hex-row successor fits; the two original over-cap rows
    # remain noncoverage candidates, never claims of value loss.
    if rhs == "0xff & n":
        assert (255 & -1) == 255 and (255 & 256) == 0
        assert query(code(rhs, destination=destination), language).narrowing_found is False
    else:
        assert query(code(rhs, destination=destination), language).narrowing_found is True


@pytest.mark.parametrize("name", ["nn", "n2"], ids=["longer-name", "digit-name"])
def test_source_identifier_is_matched_completely(name):
    assert query(code(f"255 & {name}", name=name)).narrowing_found is False


@pytest.mark.parametrize("parameter,destination,before", [
    pytest.param("const int", "unsigned char", "", id="const-source"),
    pytest.param("volatile int", "unsigned char", "", id="volatile-source"),
    pytest.param("int", "volatile unsigned char", "", id="volatile-destination"),
    pytest.param("int", "unsigned char", "  n += 1;\n", id="preceding-update"),
])
def test_existing_qualifier_and_effect_policy_is_preserved(parameter, destination, before):
    left = query(code("255 & n", parameter, destination, before=before), "cpp")
    right = query(code("n & 255", parameter, destination, before=before), "cpp")
    assert left.narrowing_found == right.narrowing_found


def test_zero_mask_does_not_hide_later_raw_conversion():
    assert query(code("0 & n", tail="  unsigned char later=n;\n")).narrowing_found is True


@pytest.mark.parametrize("language,name", [
    pytest.param("c", "bitand", id="C-word-identifier"),
    pytest.param("cpp", "nbitand", id="CPP-word-prefix-identifier"),
])
def test_word_identifiers_are_not_mask_operators(language, name):
    source = code(f"n + {name}", prefix=f"unsigned char {name}=0;\n")
    assert 256 + 0 > 255
    assert query(source, language).narrowing_found is True


@pytest.mark.parametrize("language,rhs,expected", [
    pytest.param("c", "255 & n", "inconclusive", id="C-commuted-safe"),
    pytest.param("c", "n & 255", "inconclusive", id="C-existing-safe"),
    pytest.param("cpp", "255 bitand n", "inconclusive", id="CPP-commuted-safe"),
    pytest.param("c", "511 & n", "confirmed", id="C-loss511"),
    pytest.param("cpp", "(255 bitand n) + 256", "confirmed", id="CPP-partial-loss"),
    pytest.param("c", "n", "confirmed", id="C-bare-loss"),
])
def test_original_sweep_keeps_safe_and_losing_results_distinct(tmp_path, language, rhs, expected):
    source = code(rhs)
    query(source, language)
    subject = tmp_path / ("numeric.cpp" if language == "cpp" else "numeric.c")
    subject.write_text(source, encoding="utf-8")
    result = sweep.run_smt_verb_direct(file_path=str(subject), function_name="Read",
        verb="check-integer-narrowing", source=source, hypothesis="numeric conversion")
    assert result.outcome == expected


def test_existing_unresolved_type_policy_is_not_expanded():
    prefix = "typedef int Count;\n"
    left = query(code("255 & n", parameter="Count", prefix=prefix))
    right = query(code("n & 255", parameter="Count", prefix=prefix))
    assert left.narrowing_found == right.narrowing_found


def test_cpp_unknown_literal_suffix_gets_no_builtin_mask_credit():
    assert query(code("255_tag bitand n"), "cpp").narrowing_found is True


def test_cpp_custom_left_operand_is_not_a_literal_mask():
    prefix = "struct Mask {};\nint operator&(Mask, int);\n"
    assert query(code("Mask{} & n", prefix=prefix), "cpp").narrowing_found is True
