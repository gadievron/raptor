"""Bounded standard-suffixed C integer masks in the original diagnostic APIs.

This precision contract is conditional on the retained integer model.
No source execution, ABI inference or solver proof of source safety.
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


def code(rhs, destination="unsigned char"):
    return f"void Read(int n) {{ {destination} out={rhs}; }}"


def query(source, language="c", require_clean=True):
    diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    syntax_error = parser.parse(source.encode()).root_node.has_error
    if require_clean:
        assert not syntax_error, source
    result = condition_smt.check_integer_narrowing(
        source, function_name="Read", language=language)
    return result.narrowing_found, syntax_error


@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', 'n & 0xffU', id='c-hex-U-right'),
    pytest.param('c', '0xffU & n', id='c-hex-U-left'),
    pytest.param('c', 'n & 0xffL', id='c-hex-L-right'),
    pytest.param('c', '0xffL & n', id='c-hex-L-left'),
    pytest.param('c', 'n & 0xffUL', id='c-hex-UL-right'),
    pytest.param('c', '0xffUL & n', id='c-hex-UL-left'),
    pytest.param('c', 'n & 0xffLL', id='c-hex-LL-right'),
    pytest.param('c', '0xffLL & n', id='c-hex-LL-left'),
    pytest.param('c', 'n & 0xffULL', id='c-hex-ULL-right'),
    pytest.param('c', '0xffULL & n', id='c-hex-ULL-left'),
    pytest.param('c', 'n & 0377U', id='c-octal-U-right'),
    pytest.param('c', '0377U & n', id='c-octal-U-left'),
    pytest.param('c', 'n & 0377L', id='c-octal-L-right'),
    pytest.param('c', '0377L & n', id='c-octal-L-left'),
    pytest.param('c', 'n & 0377UL', id='c-octal-UL-right'),
    pytest.param('c', '0377UL & n', id='c-octal-UL-left'),
    pytest.param('c', 'n & 0377LL', id='c-octal-LL-right'),
    pytest.param('c', '0377LL & n', id='c-octal-LL-left'),
    pytest.param('c', 'n & 0377ULL', id='c-octal-ULL-right'),
    pytest.param('c', '0377ULL & n', id='c-octal-ULL-left'),
    pytest.param('cpp', 'n & 0xffU', id='cpp-hex-U-right'),
    pytest.param('cpp', '0xffU & n', id='cpp-hex-U-left'),
    pytest.param('cpp', 'n & 0xffL', id='cpp-hex-L-right'),
    pytest.param('cpp', '0xffL & n', id='cpp-hex-L-left'),
    pytest.param('cpp', 'n & 0xffUL', id='cpp-hex-UL-right'),
    pytest.param('cpp', '0xffUL & n', id='cpp-hex-UL-left'),
    pytest.param('cpp', 'n & 0xffLL', id='cpp-hex-LL-right'),
    pytest.param('cpp', '0xffLL & n', id='cpp-hex-LL-left'),
    pytest.param('cpp', 'n & 0xffULL', id='cpp-hex-ULL-right'),
    pytest.param('cpp', '0xffULL & n', id='cpp-hex-ULL-left'),
    pytest.param('cpp', 'n & 0377U', id='cpp-octal-U-right'),
    pytest.param('cpp', '0377U & n', id='cpp-octal-U-left'),
    pytest.param('cpp', 'n & 0377L', id='cpp-octal-L-right'),
    pytest.param('cpp', '0377L & n', id='cpp-octal-L-left'),
    pytest.param('cpp', 'n & 0377UL', id='cpp-octal-UL-right'),
    pytest.param('cpp', '0377UL & n', id='cpp-octal-UL-left'),
    pytest.param('cpp', 'n & 0377LL', id='cpp-octal-LL-right'),
    pytest.param('cpp', '0377LL & n', id='cpp-octal-LL-left'),
    pytest.param('cpp', 'n & 0377ULL', id='cpp-octal-ULL-right'),
    pytest.param('cpp', '0377ULL & n', id='cpp-octal-ULL-left'),
])
def test_complete_standard_suffix_masks_fit(language, rhs):
    assert (256 & 255, -1 & 255, 0 & 255) == (0, 255, 0)
    assert all(0 <= (value & 255) <= 255 for value in range(-512, 513))
    found, _ = query(code(rhs), language)
    assert found is False

@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', '0xffU & n', id='c-0xffU'),
    pytest.param('c', '0377ULL & n', id='c-0377ULL'),
    pytest.param('c', '0xffll & n', id='c-0xffll'),
    pytest.param('c', '0377uL & n', id='c-0377uL'),
    pytest.param('cpp', '0xffU & n', id='cpp-0xffU'),
    pytest.param('cpp', '0377ULL & n', id='cpp-0377ULL'),
    pytest.param('cpp', '0xffll & n', id='cpp-0xffll'),
    pytest.param('cpp', '0377uL & n', id='cpp-0377uL'),
])
def test_original_sweep_omits_safe_mask_candidate(language, rhs):
    source = code(rhs)
    query(source, language)
    result = sweep.run_smt_verb_direct(
        file_path="suffix.c" if language == "c" else "suffix.cpp",
        function_name="Read", verb="check-integer-narrowing", source=source,
        hypothesis="complete scalar bounded mask initializer assigned to a narrow destination")
    assert result.outcome == "inconclusive"

@pytest.mark.parametrize('language,rhs,destination,value,mask', [
    pytest.param('c', '0x1ffU & n', 'unsigned char', 256, 511, id='c-0x1ffU-left'),
    pytest.param('c', 'n & 0x1ffU', 'unsigned char', 256, 511, id='c-0x1ffU-right'),
    pytest.param('c', '0377ULL & n', 'signed char', 128, 255, id='c-0377ULL-left'),
    pytest.param('c', 'n & 0377ULL', 'signed char', 128, 255, id='c-0377ULL-right'),
    pytest.param('cpp', '0x1ffU & n', 'unsigned char', 256, 511, id='cpp-0x1ffU-left'),
    pytest.param('cpp', 'n & 0x1ffU', 'unsigned char', 256, 511, id='cpp-0x1ffU-right'),
    pytest.param('cpp', '0377ULL & n', 'signed char', 128, 255, id='cpp-0377ULL-left'),
    pytest.param('cpp', 'n & 0377ULL', 'signed char', 128, 255, id='cpp-0377ULL-right'),
])
def test_destination_bound_keeps_real_loss(language, rhs, destination, value, mask):
    maximum = 255 if destination == "unsigned char" else 127
    assert value & mask > maximum
    assert query(code(rhs, destination), language)[0] is True

@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', '0x8000UL & n', id='c-0x8000UL'),
    pytest.param('c', '0100000LL & n', id='c-0100000LL'),
    pytest.param('cpp', '0x8000UL & n', id='cpp-0x8000UL'),
    pytest.param('cpp', '0100000LL & n', id='cpp-0100000LL'),
])
def test_model_cap_is_not_value_loss(language, rhs):
    assert 32767 < 32768 <= 65535
    assert query(code(rhs, "unsigned short"), language)[0] is True

@pytest.mark.parametrize('rhs', [
    pytest.param('0xfflL & n', id='boundary-0'),
    pytest.param('0377Ll & n', id='boundary-1'),
    pytest.param('0xffUU & n', id='boundary-2'),
    pytest.param('0377ULU & n', id='boundary-3'),
    pytest.param('0xff_tag & n', id='boundary-4'),
    pytest.param('0377_tag & n', id='boundary-5'),
    pytest.param('0xff /* gap */ U & n', id='boundary-6'),
    pytest.param('0377 /* gap */ U & n', id='boundary-7'),
    pytest.param('-0xffU & n', id='boundary-8'),
    pytest.param('-0377UL & n', id='boundary-9'),
    pytest.param('(0xffU & n) + 256', id='boundary-10'),
    pytest.param('(0377ULL & n) + 256', id='boundary-11'),
])
def test_invalid_or_incomplete_literal_gains_no_fit_credit(rhs):
    assert (0 & 255) + 256 == 256 > 255
    found, syntax_error = query(code(rhs), "cpp", require_clean=False)
    assert syntax_error or found is True

@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', 'n & 255U', id='c-n & 255U'),
    pytest.param('c', '255ULL & n', id='c-255ULL & n'),
    pytest.param('cpp', 'n & 255U', id='cpp-n & 255U'),
    pytest.param('cpp', '255ULL & n', id='cpp-255ULL & n'),
])
def test_decimal_suffix_priority(language, rhs):
    assert query(code(rhs), language)[0] is False

@pytest.mark.parametrize('language,parameter,destination', [
    pytest.param('c', 'const int', 'unsigned char', id='c-const'),
    pytest.param('c', 'volatile int', 'unsigned char', id='c-volatile'),
    pytest.param('c', 'int', 'volatile unsigned char', id='c-destvolatile'),
    pytest.param('cpp', 'const int', 'unsigned char', id='cpp-const'),
    pytest.param('cpp', 'volatile int', 'unsigned char', id='cpp-volatile'),
    pytest.param('cpp', 'int', 'volatile unsigned char', id='cpp-destvolatile'),
])
def test_existing_type_policy_matches_decimal(language, parameter, destination):
    source = f"void Read({parameter} n) {{ {destination} out=0xffU & n; }}"
    neighbor = f"void Read({parameter} n) {{ {destination} out=255U & n; }}"
    assert query(source, language)[0] == query(neighbor, language)[0]

@pytest.mark.parametrize('token', [
    pytest.param('0xffU', id='hex-suffix'),
    pytest.param('0377U', id='octal-suffix'),
])
def test_shared_atomic_literal_grammar_stays_unchanged(token):
    from core.audit.integer_literals import integer_literal_value
    assert integer_literal_value(token) is None
    assert query(code("n & 255U"), "c")[0] is False
