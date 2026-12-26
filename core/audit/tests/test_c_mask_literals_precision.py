"""Bounded unsuffixed hex mask precision in the original diagnostic APIs.

Octal is deliberately not added. No source execution, literal rank or ABI
inference is asserted; original JSON/SMT fixture substitutes OS confinement.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import condition_smt, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def diagnostic_pins():
    pins = tuple(os.environ.get(key) for key in (
        "SMT_DIAGNOSTIC_SOURCE_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256"))
    if all(value is None for value in pins):
        return
    assert all(pins), "diagnostic pins must all be absent or all supplied"
    for path, expected in zip((Path(condition_smt.__file__), Path(__file__)), pins):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def code(rhs, destination="unsigned char", parameter="int", name="n", before="", tail="", prefix="", extra=""):
    return prefix + f"void Read({parameter} {name}{extra}) {{\n{before}  {destination} out={rhs};\n{tail}}}\n"


def query(source, language="c", require_clean=True):
    diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    has_error = parser.parse(source.encode()).root_node.has_error
    if require_clean:
        assert not has_error, source
    result = condition_smt.check_integer_narrowing(source, function_name="Read", language=language)
    return result.narrowing_found, has_error


@pytest.mark.parametrize("language,rhs,mask,destination,maximum", [
    pytest.param("c", "n & 0xff", 255, "unsigned char", 255, id="C-right-ff"),
    pytest.param("c", "0xff & n", 255, "unsigned char", 255, id="C-left-ff"),
    pytest.param("c", "n & 0XFF", 255, "unsigned char", 255, id="C-uppercase"),
    pytest.param("c", "0x0 & n", 0, "unsigned char", 255, id="C-zero"),
    pytest.param("c", "n & 0x7f", 127, "signed char", 127, id="C-right-signed-fit"),
    pytest.param("c", "0x7f & n", 127, "signed char", 127, id="C-left-signed-fit"),
    pytest.param("cpp", "n & 0xff", 255, "unsigned char", 255, id="CPP-right-ff"),
    pytest.param("cpp", "0xff & n", 255, "unsigned char", 255, id="CPP-left-ff"),
    pytest.param("cpp", "n bitand 0xff", 255, "unsigned char", 255, id="CPP-word-right"),
    pytest.param("cpp", "0xff bitand n", 255, "unsigned char", 255, id="CPP-word-left"),
    pytest.param("cpp", "0x7f bitand n", 127, "signed char", 127, id="CPP-word-signed-fit"),
    pytest.param("c", "0x000000000000000000ff & n", 255, "unsigned char", 255, id="C-capture-limit-fit"),
])
def test_complete_unsuffixed_hex_masks_fit(language, rhs, mask, destination, maximum):
    assert (-1 & 255, 256 & 255, 128 & 127) == (255, 0, 0)
    assert 0 <= mask <= maximum
    assert all(0 <= (value & mask) <= maximum for value in (-513, -1, 0, 127, 128, 255, 256, 511))
    found, _ = query(code(rhs, destination), language)
    assert found is False


@pytest.mark.parametrize("rhs,destination,value,mask,maximum", [
    pytest.param("0x1ff & n", "unsigned char", 256, 511, 255, id="left-unsigned-loss"),
    pytest.param("n & 0x1ff", "unsigned char", 256, 511, 255, id="right-unsigned-loss"),
    pytest.param("0xff & n", "signed char", 128, 255, 127, id="left-signed-loss"),
    pytest.param("n & 0xff", "signed char", 128, 255, 127, id="right-signed-loss"),
])
def test_genuine_outside_range_neighbors_remain_candidates(rhs, destination, value, mask, maximum):
    assert (value & mask) > maximum
    # No exact converted signed-char storage value is claimed.
    found, _ = query(code(rhs, destination))
    assert found is True


@pytest.mark.parametrize("rhs,destination", [
    pytest.param("0x8000 & n", "unsigned short", id="hex-value-cap-not-safety"),
    pytest.param("0x00000000000000000000ff & n", "unsigned char", id="hex-token-budget-not-safety"),
    pytest.param("0377 & n", "unsigned char", id="C-octal-255-unmodeled"),
    pytest.param("n & 0177", "signed char", id="C-octal-127-unmodeled"),
])
def test_explicit_cap_and_octal_noncoverage_not_value_loss(rhs, destination):
    # Historical case IDs stay fixed; the two octal rows now require fit.
    # Value/token caps remain noncoverage, not a source-unsafety claim.
    assert 0o377 == 255 and 0o177 == 127 and 0x8000 == 32768
    found, _ = query(code(rhs, destination))
    if rhs in {"0377 & n", "n & 0177"}:
        assert found is False
    else:
        assert found is True


@pytest.mark.parametrize("rhs", [
    pytest.param("0xG & n", id="invalid-hex"),
    pytest.param("0x & n", id="missing-hex-digits"),
    pytest.param("08 & n", id="invalid-C-octal"),
    pytest.param("0o177 & n", id="python-octal-not-C"),
    pytest.param("0b1111111 & n", id="binary-not-added"),
    pytest.param("0xffU & n", id="hex-suffix-not-added"),
    pytest.param("0xff_tag & n", id="user-suffix-not-added"),
    pytest.param("-0xff & n", id="signed-hex-not-added"),
])
def test_unadmitted_tokens_do_not_gain_fit_credit_when_syntax_is_available(rhs):
    found, syntax_error = query(code(rhs), require_clean=False)
    # Actual grammar refusal is acceptable; never assume invalid tokens have
    # a clean parse. A clean parsed unadmitted token must retain a candidate.
    if rhs == "0xffU & n":
        assert not syntax_error
        assert found is False
    else:
        assert syntax_error or found is True


@pytest.mark.parametrize("rhs", [
    pytest.param("(0xff & n) + 256", id="partial-result"),
    pytest.param("n & (0xff)", id="parenthesized-token-not-added"),
    pytest.param("mask & n", id="symbolic-mask"),
])
def test_complete_expression_and_unknown_constant_boundaries(rhs):
    assert ((255 & 0) + 256) == 256
    found, _ = query(code(rhs, extra=", int mask"))
    assert found is True


@pytest.mark.parametrize("name", ["value", "n2"], ids=["renamed", "digit-name"])
def test_source_identifier_identity_is_complete(name):
    found, _ = query(code(f"0xff & {name}", name=name))
    assert found is False


@pytest.mark.parametrize("parameter,destination,before,prefix", [
    pytest.param("const int", "unsigned char", "", "", id="const-source"),
    pytest.param("volatile int", "unsigned char", "", "", id="volatile-source"),
    pytest.param("int", "volatile unsigned char", "", "", id="volatile-destination"),
    pytest.param("int", "unsigned char", "  n += 1;\n", "", id="preceding-update"),
    pytest.param("Alias", "unsigned char", "", "typedef int Alias;\n", id="unknown-alias-parity"),
])
def test_existing_type_and_effect_policy_matches_decimal_neighbor(parameter, destination, before, prefix):
    hex_result, _ = query(code("0xff & n", destination, parameter, before=before, prefix=prefix))
    decimal_result, _ = query(code("255 & n", destination, parameter, before=before, prefix=prefix))
    assert hex_result == decimal_result


@pytest.mark.parametrize("rhs", ["n & 255U", "255ULL & n"], ids=["right-U", "left-ULL"])
def test_existing_decimal_suffix_priority_is_preserved(rhs):
    assert query(code(rhs))[0] is False


def test_zero_hex_does_not_hide_later_raw_conversion():
    assert query(code("0x0 & n", tail="  unsigned char later=n;\n"))[0] is True


@pytest.mark.parametrize("language,rhs,destination,expected", [
    pytest.param("c", "n & 0xff", "unsigned char", "inconclusive", id="C-safe"),
    pytest.param("cpp", "0xff bitand n", "unsigned char", "inconclusive", id="CPP-safe"),
    pytest.param("c", "0x1ff & n", "unsigned char", "confirmed", id="C-lossy"),
    pytest.param("cpp", "0xff & n", "signed char", "confirmed", id="CPP-signed-lossy"),
])
def test_original_sweep_boolean_outcomes(language, rhs, destination, expected):
    source = code(rhs, destination)
    query(source, language)
    result = sweep.run_smt_verb_direct(file_path="numeric.c" if language == "c" else "numeric.cpp",
        function_name="Read", verb="check-integer-narrowing", source=source,
        hypothesis="complete scalar mask initializer assigned to a narrow destination")
    assert result.outcome == expected


@pytest.mark.parametrize("rhs", ["0xf'f & n", "0xff'ff & n"], ids=["fitting-separated-token-unmodeled", "losing-separated-token"])
def test_cpp_digit_separators_are_not_added(rhs):
    found, _ = query(code(rhs), "cpp")
    assert found is True
