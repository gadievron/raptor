"""Bounded unsuffixed C octal masks in the original diagnostic APIs.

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
    pytest.param('c', 'n & 0377', id='C-octal-right'),
    pytest.param('c', '0377 & n', id='C-octal-left'),
    pytest.param('cpp', 'n & 0377', id='CPP-octal-right'),
    pytest.param('cpp', '0377 & n', id='CPP-octal-left'),
])
def test_complete_octal_masks_fit(language, rhs):
    assert 3 * 64 + 7 * 8 + 7 == 255
    assert all((value & 255) == value for value in range(256))
    assert (256 & 255, -1 & 255, 1 & 255) == (0, 255, 1)
    found, _ = query(code(rhs), language)
    assert found is False

@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', 'n & 255', id='C-decimal-right'),
    pytest.param('c', '255 & n', id='C-decimal-left'),
    pytest.param('c', 'n & 0xff', id='C-hex-right'),
    pytest.param('c', '0xff & n', id='C-hex-left'),
    pytest.param('cpp', 'n & 255', id='CPP-decimal-right'),
    pytest.param('cpp', '255 & n', id='CPP-decimal-left'),
    pytest.param('cpp', 'n & 0xff', id='CPP-hex-right'),
    pytest.param('cpp', '0xff & n', id='CPP-hex-left'),
])
def test_decimal_hex_neighbors_keep_fit_credit(language, rhs):
    assert all(0 <= (value & 255) <= 255 for value in (-513, -1, 0, 1, 255, 256, 511))
    found, _ = query(code(rhs), language)
    assert found is False

@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', 'n & 0377', id='C-sweep-octal-right'),
    pytest.param('c', '0377 & n', id='C-sweep-octal-left'),
    pytest.param('cpp', 'n & 0377', id='CPP-sweep-octal-right'),
    pytest.param('cpp', '0377 & n', id='CPP-sweep-octal-left'),
])
def test_original_sweep_has_no_octal_width_candidate(language, rhs):
    source = code(rhs)
    query(source, language)
    result = sweep.run_smt_verb_direct(
        file_path="octal.c" if language == "c" else "octal.cpp",
        function_name="Read", verb="check-integer-narrowing", source=source,
        hypothesis="complete scalar octal mask initializer assigned to a narrow destination")
    assert result.outcome == "inconclusive"

@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', '0377U & n', id='C-octal-suffix-not-added'),
    pytest.param('cpp', '0377U & n', id='CPP-octal-suffix-not-added'),
])
def test_octal_suffixes_gain_no_fit_credit(language, rhs):
    found, _ = query(code(rhs), language)
    assert found is False

@pytest.mark.parametrize('language,rhs,destination,value,mask,expected', [
    pytest.param('c', 'n & 0777', 'unsigned char', 256, 511, 256, id='C-octal-over-uchar'),
    pytest.param('c', 'n & 0377', 'signed char', 128, 255, 128, id='C-octal-over-signed-char'),
    pytest.param('cpp', '0777 & n', 'unsigned char', 256, 511, 256, id='CPP-octal-over-uchar'),
    pytest.param('cpp', '0377 & n', 'signed char', 128, 255, 128, id='CPP-octal-over-signed-char'),
])
def test_mask_outside_destination_keeps_candidate(language, rhs, destination, value, mask, expected):
    assert value & mask == expected
    maximum = 255 if destination == "unsigned char" else 127
    assert expected > maximum
    found, _ = query(code(rhs, destination), language)
    assert found is True

@pytest.mark.parametrize('language,rhs,destination', [
    pytest.param('c', '0100000 & n', 'unsigned short', id='C-octal-over-model-cap'),
    pytest.param('cpp', 'n & 0100000', 'unsigned short', id='CPP-octal-over-model-cap'),
])
def test_octal_value_cap_remains_noncoverage(language, rhs, destination):
    assert 0o100000 == 32768 and 32767 < 32768 <= 65535
    # The value fits unsigned16, but exceeds this model's precision cap.
    found, _ = query(code(rhs, destination), language)
    assert found is True

@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', '(0377 & n) + 256', id='C-partial-result-retains-diagnostic'),
    pytest.param('cpp', '(0377 & n) + 256', id='CPP-partial-result-retains-diagnostic'),
])
def test_mask_subexpression_cannot_bound_the_complete_result(language, rhs):
    assert (0 & 255) + 256 == 256 > 255
    found, _ = query(code(rhs), language)
    assert found is True

@pytest.mark.parametrize('language,rhs', [
    pytest.param('c', '08 & n', id='C-invalid08-left'),
    pytest.param('c', 'n & 08', id='C-invalid08-right'),
])
def test_invalid_octal_never_gains_fit_credit(language, rhs):
    found, syntax_error = query(code(rhs), language, require_clean=False)
    assert syntax_error or found is True
